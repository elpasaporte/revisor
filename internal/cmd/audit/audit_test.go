package audit_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elpasaporte/revisor/internal/cmd/audit"
	domain "github.com/elpasaporte/revisor/internal/domain/audit"
	"github.com/elpasaporte/revisor/internal/domain/pwned"
)

// entries are the throwaway store, as gopass would print them decrypted.
func entries() map[string]string {
	//nolint:gosec // throwaway test passwords, not credentials
	return map[string]string{
		"web/shop":   "password\nurl: https://shop.example\n",
		"web/forum":  "password\n",
		"web/bank":   "correct horse battery staple\nurl: https://bank.example\ntotp: JBSWY3DPEHPK3PXP\n",
		"passkeys/x": "\npasskey: {\"v\":1}\n",
	}
}

// fixture makes a fake gopass that serves entries from files, and a git
// repository that stands for the store. It returns their paths.
func fixture(t *testing.T) (string, string) {
	t.Helper()

	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	storeDir := filepath.Join(root, "store")

	for name, content := range entries() {
		for _, path := range []string{filepath.Join(plain, name), filepath.Join(storeDir, name+".gpg")} {
			err := os.MkdirAll(filepath.Dir(path), 0o700)
			if err != nil {
				t.Fatal(err)
			}

			err = os.WriteFile(path, []byte(content), 0o600)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	env := append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test", "GIT_AUTHOR_DATE=2020-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test", "GIT_COMMITTER_DATE=2020-01-01T00:00:00Z",
	)

	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"commit", "-q", "-m", "init"}} {
		//nolint:gosec // fixed git commands on a temp dir
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", storeDir}, args...)...)
		cmd.Env = env

		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	gopassBin := filepath.Join(root, "gopass")
	script := fmt.Sprintf(`#!/bin/sh
case "$1" in
ls) cd %[1]q && find . -type f | sed 's|^\./||' ;;
show) for name; do :; done; cat %[1]q/"$name" ;;
*) exit 1 ;;
esac
`, plain)

	err := os.WriteFile(gopassBin, []byte(script), 0o700) //nolint:gosec // the fake must be executable
	if err != nil {
		t.Fatal(err)
	}

	return gopassBin, storeDir
}

func pwnedServer(t *testing.T) *httptest.Server {
	t.Helper()

	hash := pwned.Sum([]byte("password"))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/range/"+hash.Prefix() {
			_, err := fmt.Fprintf(w, "%s:99\r\n", hash.Suffix())
			if err != nil {
				t.Error(err)
			}
		}
	}))
	t.Cleanup(server.Close)

	return server
}

func runAudit(t *testing.T, args ...string) string {
	t.Helper()

	gopassBin, storeDir := fixture(t)
	server := pwnedServer(t)

	config := filepath.Join(t.TempDir(), "config.toml")

	err := os.WriteFile(config, fmt.Appendf(nil, "[hibp]\nurl = %q\n", server.URL), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	cmd := audit.Command()
	cmd.Writer = &out
	cmd.ErrWriter = &out

	args = append([]string{"audit", "--config", config, "--gopass", gopassBin, "--store", storeDir}, args...)

	err = cmd.Run(t.Context(), args)
	if err != nil {
		t.Fatalf("audit: %v\n%s", err, out.String())
	}

	return out.String()
}

func TestAuditTable(t *testing.T) {
	t.Parallel()

	out := runAudit(t)

	for _, want := range []string{
		"pwned    web/forum   seen 99 times in breaches",
		"reused   web/shop    same password as web/forum",
		"no-totp  web/shop    a URL but no one-time code",
		"old      web/bank    unchanged since 2020-01-01",
		"passkey  passkeys/x  1 passkey",
		"4 entries audited, 3 with a password: pwned 2, reused 2, weak 2, no-totp 1, old 3, passkey 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	if strings.Contains(out, "correct horse") || strings.Contains(out, "password\n") {
		t.Errorf("a password was printed:\n%s", out)
	}
}

func TestAuditJSONOfflineFolder(t *testing.T) {
	t.Parallel()

	out := runAudit(t, "--json", "--offline", "--max-age", "100000", "web")

	var report domain.Report

	err := json.Unmarshal([]byte(out), &report)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	if report.Entries != 3 || report.Breaches ||
		report.Count(domain.CheckPwned) != 0 || report.Count(domain.CheckOld) != 0 {
		t.Errorf("report = %+v", report)
	}

	if report.Count(domain.CheckReused) != 2 || report.Count(domain.CheckWeak) != 2 {
		t.Errorf("findings = %+v", report.Findings)
	}
}
