package gopass_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/elpasaporte/revisor/internal/infra/gopass"
)

// runner answers from a map of joined arguments and records every call.
type runner struct {
	answers map[string]string
	calls   [][]string
}

var errUnknown = errors.New("unknown command")

func (r *runner) Run(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, args)

	answer, ok := r.answers[strings.Join(args, " ")]
	if !ok {
		return nil, errUnknown
	}

	return []byte(answer), nil
}

func TestStore(t *testing.T) {
	t.Parallel()

	r := &runner{answers: map[string]string{
		"ls --flat": "web/example\n\npasskeys/example.com/alice\n",
		"show --nosync --nofuzzysearch --unsafe --noparsing -- -dash": "pw\nurl: x\n",
		"config mounts.path": "/stores/root\n",
	}, calls: nil}
	store := gopass.New(r)

	names, err := store.List(t.Context())
	if err != nil || !slices.Equal(names, []string{"web/example", "passkeys/example.com/alice"}) {
		t.Errorf("List = %v, %v", names, err)
	}

	raw, err := store.Show(t.Context(), "-dash")
	if err != nil || string(raw) != "pw\nurl: x\n" {
		t.Errorf("Show = %q, %v", raw, err)
	}

	path, err := store.Path(t.Context())
	if err != nil || path != "/stores/root" {
		t.Errorf("Path = %q, %v", path, err)
	}

	_, err = store.Show(t.Context(), "missing")
	if !errors.Is(err, errUnknown) {
		t.Errorf("Show(missing) err = %v", err)
	}
}

func fakeGopass(t *testing.T, script string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "gopass")

	err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700) //nolint:gosec // the fake must be executable
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestExec(t *testing.T) {
	t.Parallel()

	bin := fakeGopass(t, `printf '%s|' "$@"`)

	out, err := gopass.Exec{Binary: bin}.Run(t.Context(), "show", "--", "a b")
	if err != nil || string(out) != "show|--|a b|" {
		t.Errorf("Run = %q, %v", out, err)
	}
}

func TestExecFails(t *testing.T) {
	t.Parallel()

	bin := fakeGopass(t, "echo half; echo 'entry is not in the password store' >&2; exit 11")

	out, err := gopass.Exec{Binary: bin}.Run(t.Context(), "show", "x")
	if !errors.Is(err, gopass.ErrGopass) || !strings.Contains(err.Error(), "not in the password store") || out != nil {
		t.Errorf("Run = %q, %v", out, err)
	}
}

func TestReadAll(t *testing.T) {
	t.Parallel()

	want := bytes.Repeat([]byte("0123456789"), 1000)

	got, err := gopass.ReadAll(iotest.HalfReader(bytes.NewReader(want)))
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("ReadAll returned %d bytes, %v", len(got), err)
	}
}
