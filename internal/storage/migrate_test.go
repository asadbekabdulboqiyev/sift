package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

type recExecer struct {
	got []string
	err error
}

func (r *recExecer) Exec(_ context.Context, sql string) error {
	if r.err != nil {
		return r.err
	}
	r.got = append(r.got, sql)
	return nil
}

func TestMigrateAppliesUpFilesInOrder(t *testing.T) {
	dir := fstest.MapFS{
		"002_b.up.sql":   {Data: []byte("B")},
		"001_a.up.sql":   {Data: []byte("A")},
		"003_c.down.sql": {Data: []byte("C")},
		"notes.txt":      {Data: []byte("ignored")},
	}
	rec := &recExecer{}
	if err := Migrate(context.Background(), rec, dir); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if strings.Join(rec.got, ",") != "A,B" {
		t.Fatalf("applied %v, want [A B] (down files are never automatic)", rec.got)
	}
}

func TestMigrateFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := fstest.MapFS{"001_a.up.sql": {Data: []byte("A")}}

	boom := errors.New("connection lost")
	err := Migrate(ctx, &recExecer{err: boom}, dir)
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want %v", err, boom)
	}
	if !strings.Contains(err.Error(), "001_a.up.sql") {
		t.Fatalf("error does not name the failing migration: %v", err)
	}

	if err := Migrate(ctx, &recExecer{}, fstest.MapFS{"x.down.sql": {Data: []byte("D")}}); err == nil {
		t.Fatal("Migrate accepted a directory with no up files")
	}
	if err := Migrate(ctx, &recExecer{}, fstest.MapFS{"empty.up.sql": {Data: nil}}); err == nil {
		t.Fatal("Migrate accepted an empty migration")
	}
	if err := Migrate(ctx, nil, dir); err == nil {
		t.Fatal("Migrate accepted a nil execer")
	}
	if err := Migrate(ctx, &recExecer{}, nil); err == nil {
		t.Fatal("Migrate accepted a nil source")
	}
}
