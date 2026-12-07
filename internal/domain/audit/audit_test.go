package audit_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elpasaporte/revisor/internal/domain/audit"
	"github.com/elpasaporte/revisor/internal/domain/pwned"
)

var errLocked = errors.New("no secret key")

// store serves entries from memory and keeps every slice it hands out, so a
// test can check that each one was cleared.
type store struct {
	entries map[string]string
	locked  string
	mu      sync.Mutex
	given   [][]byte
}

func (s *store) List(context.Context) ([]string, error) {
	names := make([]string, 0, len(s.entries)+1)
	for name := range s.entries {
		names = append(names, name)
	}

	if s.locked != "" {
		names = append(names, s.locked)
	}

	return names, nil
}

func (s *store) Show(_ context.Context, name string) ([]byte, error) {
	if name == s.locked {
		return nil, errLocked
	}

	raw := []byte(s.entries[name])

	s.mu.Lock()
	s.given = append(s.given, raw)
	s.mu.Unlock()

	return raw, nil
}

type history map[string]time.Time

func (h history) LastChanged(context.Context) (map[string]time.Time, error) {
	return h, nil
}

// lengthScorer calls anything shorter than 12 bytes weak.
type lengthScorer struct{}

func (lengthScorer) Score(password []byte) int {
	return min(len(password)/3, 4)
}

// ranges answers from a fixed set of passwords and records every prefix it
// was asked for.
type ranges struct {
	leaked map[string]int
	mu     sync.Mutex
	asked  []string
}

func (r *ranges) Range(_ context.Context, prefix string) (map[string]int, error) {
	r.mu.Lock()
	r.asked = append(r.asked, prefix)
	r.mu.Unlock()

	counts := map[string]int{"0000000000000000000000000000000000A": 0}

	for password, n := range r.leaked {
		if hash := pwned.Sum([]byte(password)); hash.Prefix() == prefix {
			counts[hash.Suffix()] = n
		}
	}

	return counts, nil
}

func now() time.Time {
	return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
}

func newStore() *store {
	return &store{
		//nolint:gosec // throwaway test passwords, not credentials
		entries: map[string]string{
			"web/bank":             "correct horse battery staple\nurl: https://bank.example\ntotp: JBSWY3DPEHPK3PXP\n",
			"web/shop":             "password\nurl: https://shop.example\n",
			"web/forum":            "password\n",
			"mail/old":             "a much longer passphrase\n",
			"passkeys/example/bob": "\npasskey: {\"v\":1}\n",
			"social/sso":           "\nlogin-method: google\nurl: https://social.example\n",
		},
		locked: "shared/theirs",
	}
}

func run(t *testing.T, st *store, r audit.Ranges, prefix string) audit.Report {
	t.Helper()

	auditor := audit.Auditor{
		Store: st,
		History: history{
			"mail/old": now().AddDate(-3, 0, 0),
			"web/bank": now().AddDate(0, -1, 0),
		},
		Scorer: lengthScorer{},
		Ranges: r,
		Options: audit.Options{
			Prefix:      prefix,
			MaxAge:      2 * 365 * 24 * time.Hour,
			WeakBelow:   3,
			Concurrency: 2,
			Now:         now(),
		},
	}

	report, err := auditor.Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return report
}

func summary(report audit.Report) []string {
	lines := make([]string, 0, len(report.Findings))
	for _, f := range report.Findings {
		lines = append(lines, string(f.Check)+" "+f.Entry)
	}

	return lines
}

func TestRun(t *testing.T) {
	t.Parallel()

	st := newStore()
	r := &ranges{leaked: map[string]int{"password": 42}}

	report := run(t, st, r, "")

	want := []string{
		"pwned web/forum",
		"pwned web/shop",
		"reused web/forum",
		"reused web/shop",
		"weak web/forum",
		"weak web/shop",
		"no-totp web/shop",
		"old mail/old",
		"passkey passkeys/example/bob",
		"unreadable shared/theirs",
	}

	if got := summary(report); !slices.Equal(got, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if report.Entries != 7 || report.Checked != 4 || !report.Breaches {
		t.Errorf("entries %d, checked %d, breaches %v", report.Entries, report.Checked, report.Breaches)
	}

	for _, f := range report.Findings {
		checkDetail(t, f)
	}
}

func checkDetail(t *testing.T, f audit.Finding) {
	t.Helper()

	want := map[audit.Check]bool{
		audit.CheckPwned:   f.Seen == 42,
		audit.CheckReused:  len(f.Shared) == 1 && f.Shared[0] != f.Entry,
		audit.CheckWeak:    f.Score != nil && *f.Score == 2,
		audit.CheckPasskey: f.Passkeys == 1,
	}

	if ok, checked := want[f.Check]; checked && !ok {
		t.Errorf("wrong detail: %+v", f)
	}
}

func TestRunSendsOnlyPrefixes(t *testing.T) {
	t.Parallel()

	r := &ranges{leaked: nil}
	run(t, newStore(), r, "")

	// Three distinct passwords, one of them shared by two entries.
	if len(r.asked) != 3 {
		t.Errorf("asked %d times: %v", len(r.asked), r.asked)
	}

	for _, prefix := range r.asked {
		if !pwned.IsPrefix(prefix) {
			t.Errorf("sent %q, not a five-character prefix", prefix)
		}
	}
}

func TestRunClearsEveryEntry(t *testing.T) {
	t.Parallel()

	st := newStore()
	run(t, st, &ranges{leaked: nil}, "")

	if len(st.given) == 0 {
		t.Fatal("nothing was read")
	}

	for _, raw := range st.given {
		if slices.ContainsFunc(raw, func(b byte) bool { return b != 0 }) {
			t.Errorf("an entry was left in memory: %q", raw)
		}
	}
}

func TestRunOfflineAndScoped(t *testing.T) {
	t.Parallel()

	report := run(t, newStore(), nil, "web/")

	want := []string{
		"reused web/forum",
		"reused web/shop",
		"weak web/forum",
		"weak web/shop",
		"no-totp web/shop",
	}

	if got := summary(report); !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}

	if report.Entries != 3 || report.Breaches {
		t.Errorf("entries %d, breaches %v", report.Entries, report.Breaches)
	}
}

var errDown = errors.New("down")

type failingRanges struct{}

func (failingRanges) Range(context.Context, string) (map[string]int, error) {
	return nil, errDown
}

func TestRunFailsWhenTheLookupFails(t *testing.T) {
	t.Parallel()

	auditor := audit.Auditor{
		Store:   newStore(),
		History: nil,
		Scorer:  lengthScorer{},
		Ranges:  failingRanges{},
		Options: audit.Options{Prefix: "", MaxAge: time.Hour, WeakBelow: 3, Concurrency: 1, Now: now()},
	}

	_, err := auditor.Run(t.Context())
	if !errors.Is(err, errDown) {
		t.Errorf("err = %v, want %v", err, errDown)
	}
}
