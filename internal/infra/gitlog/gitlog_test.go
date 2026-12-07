package gitlog_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/elpasaporte/revisor/internal/infra/gitlog"
)

func TestParse(t *testing.T) {
	t.Parallel()

	log := bytes.NewBufferString("\x00200\n\nweb/a.gpg\n\x00100\n\nweb/a.gpg\nweb/b c.gpg\n.gpg-id\n")

	changed, err := gitlog.Parse(log)
	if err != nil {
		t.Fatal(err)
	}

	if len(changed) != 2 || changed["web/a"].Unix() != 200 || changed["web/b c"].Unix() != 100 {
		t.Errorf("changed = %v", changed)
	}
}

// commit writes files into dir and commits them at the given time, with a
// git configuration of its own.
func commit(t *testing.T, dir string, when time.Time, files ...string) {
	t.Helper()

	for _, name := range files {
		path := filepath.Join(dir, name)

		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(path, []byte(when.String()), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	date := when.Format(time.RFC3339)
	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test", "GIT_AUTHOR_DATE="+date,
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test", "GIT_COMMITTER_DATE="+date,
	)

	for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "change"}} {
		//nolint:gosec // fixed git commands on a temp dir
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env

		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func TestLastChanged(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	cmd := exec.CommandContext(t.Context(), "git", "init", "-q", dir) //nolint:gosec // a temp dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	commit(t, dir, old, "web/a.gpg", "web/ünïcode.gpg", ".gpg-id")
	commit(t, dir, recent, "web/a.gpg")

	changed, err := gitlog.History{Git: "git", Dir: dir}.LastChanged(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if !changed["web/a"].Equal(recent) || !changed["web/ünïcode"].Equal(old) || len(changed) != 2 {
		t.Errorf("changed = %v", changed)
	}
}

func TestLastChangedOutsideARepository(t *testing.T) {
	t.Parallel()

	_, err := gitlog.History{Git: "git", Dir: t.TempDir()}.LastChanged(t.Context())
	if err == nil {
		t.Error("no error outside a repository")
	}
}
