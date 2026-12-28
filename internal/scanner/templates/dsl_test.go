package templates

// dsl_test.go - the DSL evaluator is what decides whether a matcher fires, so
// its arithmetic, comparisons, boolean logic and functions are pinned here
// directly (the fuzz target explores the same surface with hostile input).

import (
	"strings"
	"testing"
)

func testDSLEnv() dslEnv {
	return dslEnv{
		StatusCode: 200, Body: "hello world", Header: "Server: test",
		ContentType: "text/html", ContentLength: 11, DurationSec: 1.5,
		Scheme: "http", Host: "example.test", Port: "80",
		Bodies: []string{"hello world"}, Headers: []string{"Server: test"},
	}
}

func evalDSLExpr(t *testing.T, expr string) (dslValue, error) {
	t.Helper()
	node, err := parseDSL(expr)
	if err != nil {
		return dslValue{}, err
	}
	return evalDSL(node, testDSLEnv())
}

func wantNum(t *testing.T, expr string, want float64) {
	t.Helper()
	got, err := evalDSLExpr(t, expr)
	if err != nil {
		t.Errorf("%s: unexpected error: %v", expr, err)
		return
	}
	if got.typ != 'n' || got.num != want {
		t.Errorf("%s = %v (type %c), want number %v", expr, got.num, got.typ, want)
	}
}

func wantBool(t *testing.T, expr string, want bool) {
	t.Helper()
	got, err := evalDSLExpr(t, expr)
	if err != nil {
		t.Errorf("%s: unexpected error: %v", expr, err)
		return
	}
	if got.typ != 'b' || got.b != want {
		t.Errorf("%s = %v (type %c), want bool %v", expr, got.b, got.typ, want)
	}
}

func wantStr(t *testing.T, expr string, want string) {
	t.Helper()
	got, err := evalDSLExpr(t, expr)
	if err != nil {
		t.Errorf("%s: unexpected error: %v", expr, err)
		return
	}
	if got.typ != 's' || got.str != want {
		t.Errorf("%s = %q (type %c), want string %q", expr, got.str, got.typ, want)
	}
}

func wantErr(t *testing.T, expr, contains string) {
	t.Helper()
	_, err := evalDSLExpr(t, expr)
	if err == nil {
		t.Errorf("%s: no error, want one containing %q", expr, contains)
		return
	}
	if !strings.Contains(err.Error(), contains) {
		t.Errorf("%s: error = %q, want it to contain %q", expr, err, contains)
	}
}

func TestDSLArithmetic(t *testing.T) {
	wantNum(t, "1 + 2 * 3", 7) // precedence: * binds tighter than +
	wantNum(t, "(1 + 2) * 3", 9)
	wantNum(t, "10 / 4", 2.5)
	wantNum(t, "10 % 3", 1)
	wantNum(t, "2 - 5", -3)
}

// TestDSLModuloUsesTheIntegerDivisor is the regression for the fuzz find:
// 0.5 is a non-zero float, but int64(0.5) is 0, and x % 0 panicked.
func TestDSLModuloUsesTheIntegerDivisor(t *testing.T) {
	wantErr(t, "10 % 0", "modulo by zero")
	wantErr(t, "10 % 0.5", "modulo by zero")
	wantErr(t, "10 % -0.9", "modulo by zero")
	wantNum(t, "10 % 1.5", 0) // int64(1.5) == 1, so 10 % 1 == 0
	wantErr(t, "10 / 0", "division by zero")
}

func TestDSLComparisons(t *testing.T) {
	wantBool(t, "2 > 1", true)
	wantBool(t, "2 >= 2", true)
	wantBool(t, "2 < 2", false)
	wantBool(t, `"a" == "a"`, true)
	wantBool(t, `"a" != "b"`, true)
	wantBool(t, "1 == 1.0", true)
}

func TestDSLBooleanLogic(t *testing.T) {
	wantBool(t, "true && false", false)
	wantBool(t, "true && true", true)
	wantBool(t, "1 == 2 || 1 == 1", true)
	wantBool(t, "!false", true)
	wantBool(t, "!(1 == 1)", false)
	wantBool(t, "1 == 1 && 2 == 2 || 1 == 2", true)
}

func TestDSLEnvironmentVariables(t *testing.T) {
	wantBool(t, "status_code == 200", true)
	wantBool(t, "content_length == 11", true)
	wantBool(t, "duration >= 1.4", true)
	wantBool(t, `content_type == "text/html"`, true)
	wantBool(t, `body_1 == "hello world"`, true)
	wantBool(t, `header_2 == ""`, true) // no second header in the environment
	wantErr(t, "no_such_variable > 1", `unknown variable "no_such_variable"`)
}

func TestDSLFunctions(t *testing.T) {
	wantBool(t, `contains(body, "hello")`, true)
	wantBool(t, `contains(body, "nope")`, false)
	wantBool(t, `contains_all(body, "hello", "world")`, true)
	wantBool(t, `contains_all(body, "hello", "nope")`, false)
	wantBool(t, `contains_any(body, "nope", "world")`, true)
	wantBool(t, `regex("^h.*d$", body)`, true)
	wantBool(t, `regex("^z", body)`, false)
	wantNum(t, "len(body)", 11)
	wantStr(t, `to_upper("abc")`, "ABC")
	wantStr(t, `to_lower("ABC")`, "abc")
	wantStr(t, `trim("  x  ")`, "x")
	wantBool(t, `starts_with(body, "hell")`, true)
	wantBool(t, `ends_with(body, "world")`, true)
	wantStr(t, `replace("a-b-c", "-", "+")`, "a+b+c")
	wantBool(t, `compare_versions("1.2.3", ">=", "1.2.0")`, true)
	wantBool(t, `compare_versions("1.2.3", "<", "1.2.0")`, false)
}

func TestDSLErrors(t *testing.T) {
	for _, tc := range []struct{ expr, want string }{
		{`((((`, "expected"},
		{`contains(`, "expected"},
		{`"unterminated`, "unterminated string"},
		{`nope(1)`, `unsupported DSL function "nope"`},
		{`contains("only-one")`, "needs at least 2 arguments"},
		{`1 +`, "expected"},
		{`@`, "unexpected character"},
	} {
		wantErr(t, tc.expr, tc.want)
	}
}
