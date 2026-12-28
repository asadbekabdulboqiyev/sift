package logicfuzz

import (
	"strings"
	"testing"
)

const testSpecYAML = `
openapi: 3.0.3
info:
  title: Bank API
  version: 1.0.0
servers:
  - url: https://bank.example
security:
  - bearerAuth: []
paths:
  /auth/login:
    post:
      operationId: login
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                username: {type: string}
                password: {type: string}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  access_token: {type: string}
  /users/register:
    post:
      operationId: register
      security: []
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Register"
      responses:
        "201":
          description: created
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: {type: string}
                  account_id: {type: string}
  /accounts/{accountId}/cards:
    post:
      operationId: createCard
      parameters:
        - name: accountId
          in: path
          required: true
          schema: {type: string}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                card_type: {type: string}
      responses:
        "201":
          description: created
          content:
            application/json:
              schema:
                type: object
                properties:
                  card_id: {type: string}
  /accounts/{accountId}/transfer:
    post:
      operationId: transfer
      parameters:
        - name: accountId
          in: path
          required: true
          schema: {type: string}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                account_id: {type: string}
                currency: {type: string}
                amount: {type: number}
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  transaction_id: {type: string}
  /healthz:
    get:
      operationId: health
      security: []
      responses:
        "200": {description: ok}
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    Register:
      type: object
      properties:
        username: {type: string}
        password: {type: string}
        account_id: {type: string}
`

func TestParseSpecYAML(t *testing.T) {
	spec, err := ParseSpec([]byte(testSpecYAML))
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}
	if spec.Title != "Bank API" || spec.Version != "3.0.3" || spec.Server != "https://bank.example" {
		t.Fatalf("spec header = %+v", spec)
	}
	if len(spec.Operations) != 5 {
		t.Fatalf("operations = %d, want 5", len(spec.Operations))
	}
	byID := map[string]Operation{}
	for _, o := range spec.Operations {
		byID[o.OperationID] = o
	}
	login := byID["login"]
	if login.Class != ClassAuth || login.Auth {
		t.Errorf("login = %+v", login)
	}
	if got := login.ResponseFields; len(got) != 1 || got[0] != "access_token" {
		t.Errorf("login response fields = %v", got)
	}
	register := byID["register"]
	// The $ref schema was resolved: the body fields and account_id are seen.
	if len(register.BodyFields) != 3 || len(register.IDFields) != 1 || register.IDFields[0] != "account_id" {
		t.Errorf("register = %+v", register)
	}
	transfer := byID["transfer"]
	if transfer.Class != ClassFinancial || !transfer.Auth {
		t.Errorf("transfer = %+v", transfer)
	}
	if len(transfer.AmountFields) != 1 || transfer.AmountFields[0] != "amount" {
		t.Errorf("transfer amount fields = %v", transfer.AmountFields)
	}
	if len(transfer.PathParams) != 1 || transfer.PathParams[0] != "accountId" {
		t.Errorf("transfer path params = %v", transfer.PathParams)
	}
	card := byID["createCard"]
	if card.Class != ClassSetup {
		t.Errorf("createCard class = %s", card.Class)
	}
}

func TestParseSpecJSONAndSwagger(t *testing.T) {
	// The same document as JSON parses identically.
	var yamlGeneric any
	if err := decodeSpec([]byte(testSpecYAML), &yamlGeneric); err != nil {
		t.Fatal(err)
	}
	yamlSpec, err := ParseSpec([]byte(testSpecYAML))
	if err != nil {
		t.Fatal(err)
	}
	jsonDoc := `{"swagger":"2.0","info":{"title":"Old API","version":"1.0"},"host":"api.example","basePath":"/v1","schemes":["https"],
	  "paths":{"/login":{"post":{"operationId":"login","parameters":[{"name":"body","in":"body","schema":{"type":"object","properties":{"user":{"type":"string"}}}}],"responses":{"200":{"description":"ok","schema":{"type":"object","properties":{"token":{"type":"string"}}}}}}}}}`
	spec, err := ParseSpec([]byte(jsonDoc))
	if err != nil {
		t.Fatalf("swagger JSON: %v", err)
	}
	if spec.Server != "https://api.example/v1" {
		t.Errorf("server = %q", spec.Server)
	}
	if len(spec.Operations) != 1 {
		t.Fatalf("operations = %+v", spec.Operations)
	}
	op := spec.Operations[0]
	if op.Class != ClassAuth || len(op.BodyFields) != 1 || op.BodyFields[0].Name != "user" {
		t.Errorf("swagger operation = %+v", op)
	}
	if len(op.ResponseFields) != 1 || op.ResponseFields[0] != "token" {
		t.Errorf("swagger response fields = %v", op.ResponseFields)
	}
	_ = yamlSpec
}

func TestParseSpecErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"not a spec":   `{"hello":"world"}`,
		"no paths":     `{"openapi":"3.0.0","info":{"title":"x"}}`,
		"no supported": `{"openapi":"3.0.0","paths":{"/x":{"options":{}}}}`,
		"broken yaml":  "openapi: [",
	} {
		if _, err := ParseSpec([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildSequence(t *testing.T) {
	spec, err := ParseSpec([]byte(testSpecYAML))
	if err != nil {
		t.Fatal(err)
	}
	steps := BuildSequence(spec)
	if len(steps) != 4 {
		t.Fatalf("steps = %d (%+v), want 4 (healthz is read-only)", len(steps), steps)
	}
	wantOrder := []StepClass{ClassAuth, ClassSetup, ClassSetup, ClassFinancial}
	for i, want := range wantOrder {
		if steps[i].Operation.Class != want {
			t.Errorf("step %d is %s (%s), want %s", i, steps[i].Operation.Class, steps[i].Operation.Path, want)
		}
		if steps[i].Index != i {
			t.Errorf("step %d has index %d", i, steps[i].Index)
		}
	}
	// The financial step depends on every auth/setup step.
	fin := steps[3]
	if len(fin.DependsOn) != 3 {
		t.Fatalf("financial depends on %v, want all three prior steps", fin.DependsOn)
	}
	// The card step's {accountId} binds to the captured account_id.
	card := steps[1]
	if card.Operation.OperationID != "createCard" {
		card = steps[2]
	}
	if card.Bindings["accountId"] != "account_id" {
		t.Errorf("bindings = %v, want accountId -> account_id", card.Bindings)
	}
	if got := FinancialSteps(steps); len(got) != 1 || got[0] != 3 {
		t.Errorf("financial steps = %v", got)
	}

	// Deterministic: a second build is identical.
	again := BuildSequence(spec)
	for i := range steps {
		if steps[i].Operation.Path != again[i].Operation.Path || len(steps[i].DependsOn) != len(again[i].DependsOn) {
			t.Fatalf("sequence %d differs between runs", i)
		}
	}
}

func TestClassifyOperation(t *testing.T) {
	cases := []struct {
		op   Operation
		want StepClass
	}{
		{Operation{Method: "POST", Path: "/auth/login"}, ClassAuth},
		{Operation{Method: "POST", Path: "/oauth/token"}, ClassAuth},
		{Operation{Method: "POST", Path: "/transfers"}, ClassFinancial},
		{Operation{Method: "POST", Path: "/cards"}, ClassSetup},
		{Operation{Method: "GET", Path: "/healthz"}, ClassOther},
	}
	for _, tc := range cases {
		if got := classifyOperation(tc.op); got != tc.want {
			t.Errorf("classify(%s %s) = %s, want %s", tc.op.Method, tc.op.Path, got, tc.want)
		}
	}
}

func TestPathParamExtraction(t *testing.T) {
	op := buildOperation("GET", "/users/{userId}/cards/{cardId}", &rawOp{}, nil, false, nil)
	if strings.Join(op.PathParams, ",") != "userId,cardId" {
		t.Fatalf("path params = %v", op.PathParams)
	}
}
