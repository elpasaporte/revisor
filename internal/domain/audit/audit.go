// Package audit walks a gopass store and reports weak, reused, leaked and old
// passwords, logins without a one-time code, and the entries that hold
// passkeys.
//
// The report names entries and never holds a password. Each decrypted entry
// is cleared as soon as it has been read; reuse is found by comparing keyed
// hashes, and only the first five hex characters of a password's SHA-1 are
// given to the breach lookup.
package audit

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/elpasaporte/revisor/internal/domain/entry"
	"github.com/elpasaporte/revisor/internal/domain/pwned"
)

// Store lists and decrypts entries.
type Store interface {
	// List returns the name of every entry.
	List(ctx context.Context) ([]string, error)
	// Show returns the decrypted entry. The caller clears the bytes.
	Show(ctx context.Context, name string) ([]byte, error)
}

// History tells when each entry was last changed.
type History interface {
	// LastChanged maps entry names to the time of the last commit that
	// changed them. Entries it does not know are left out.
	LastChanged(ctx context.Context) (map[string]time.Time, error)
}

// Scorer rates a password from 0 (guessed at once) to 4 (strong).
type Scorer interface {
	Score(password []byte) int
}

// Ranges answers Have I Been Pwned's range query: every known hash suffix
// under a five-character prefix, with how often it was seen.
type Ranges interface {
	Range(ctx context.Context, prefix string) (map[string]int, error)
}

// Options tune the checks.
type Options struct {
	// Prefix limits the audit to one folder; empty means the whole store.
	Prefix string
	// MaxAge is how long a password may go unchanged.
	MaxAge time.Duration
	// WeakBelow is the lowest score that is not weak.
	WeakBelow int
	// Concurrency is how many range queries run at once.
	Concurrency int
	// Now is the time ages are measured from.
	Now time.Time
}

// Auditor runs the checks. History and Ranges may be nil: without History no
// entry is old, and without Ranges nothing is looked up.
type Auditor struct {
	Store   Store
	History History
	Scorer  Scorer
	Ranges  Ranges
	Options Options
}

// Report is the result of one audit.
type Report struct {
	// Entries is how many entries were audited.
	Entries int `json:"entries"`
	// Checked is how many of them have a password.
	Checked int `json:"checked"`
	// Breaches is true when the breach lookup ran.
	Breaches bool `json:"breaches"`
	// Findings are sorted by check, then by entry.
	Findings []Finding `json:"findings"`
}

// Count returns how many findings are of check.
func (r Report) Count(check Check) int {
	n := 0

	for _, f := range r.Findings {
		if f.Check == check {
			n++
		}
	}

	return n
}

// state is what one run gathers while it reads the entries. It holds hashes
// of passwords, never the passwords.
type state struct {
	key      []byte
	reuse    map[[sha256.Size]byte][]string
	hashes   map[pwned.Hash][]string
	findings []Finding
}

// Run audits the store.
func (a *Auditor) Run(ctx context.Context) (Report, error) {
	names, err := a.Store.List(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("listing entries: %w", err)
	}

	names = slices.DeleteFunc(names, func(name string) bool { return !a.inScope(name) })
	slices.Sort(names)

	changed := map[string]time.Time{}
	if a.History != nil {
		changed, err = a.History.LastChanged(ctx)
		if err != nil {
			return Report{}, fmt.Errorf("reading history: %w", err)
		}
	}

	st := newState()
	defer st.clear()

	checked, err := a.readAll(ctx, st, names, changed)
	if err != nil {
		return Report{}, err
	}

	report := Report{Entries: len(names), Checked: checked, Breaches: a.Ranges != nil, Findings: nil}

	st.findings = append(st.findings, st.reused()...)

	if a.Ranges != nil {
		leaked, err := a.leaked(ctx, st.hashes)
		if err != nil {
			return Report{}, err
		}

		st.findings = append(st.findings, leaked...)
	}

	slices.SortFunc(st.findings, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(x.Check.rank(), y.Check.rank()), strings.Compare(x.Entry, y.Entry))
	})
	report.Findings = st.findings

	return report, nil
}

func (a *Auditor) inScope(name string) bool {
	prefix := strings.Trim(a.Options.Prefix, "/")

	return prefix == "" || name == prefix || strings.HasPrefix(name, prefix+"/")
}

func newState() *state {
	key := make([]byte, sha256.BlockSize)
	_, _ = rand.Read(key) // crypto/rand.Read never fails

	return &state{
		key:      key,
		reuse:    make(map[[sha256.Size]byte][]string),
		hashes:   make(map[pwned.Hash][]string),
		findings: nil,
	}
}

// readAll decrypts each entry in turn, inspects it and clears it. It returns
// how many entries have a password. An entry that cannot be decrypted is a
// finding, not an error.
func (a *Auditor) readAll(ctx context.Context, st *state, names []string, changed map[string]time.Time) (int, error) {
	checked := 0

	for _, name := range names {
		raw, err := a.Store.Show(ctx, name)
		if err != nil {
			if ctx.Err() != nil {
				return 0, fmt.Errorf("reading %s: %w", name, ctx.Err())
			}

			st.findings = append(st.findings, Finding{Check: CheckUnreadable, Entry: name, Reason: err.Error()})

			continue
		}

		if a.inspect(st, name, raw, changed) {
			checked++
		}

		clear(raw)
	}

	return checked, nil
}

// inspect runs the per-entry checks and reports whether the entry has a
// password.
func (a *Auditor) inspect(st *state, name string, raw []byte, changed map[string]time.Time) bool {
	parsed := entry.Parse(raw)

	if parsed.Passkeys > 0 {
		st.findings = append(st.findings, Finding{Check: CheckPasskey, Entry: name, Passkeys: parsed.Passkeys})
	}

	if len(parsed.Password) == 0 {
		return false
	}

	if score := a.Scorer.Score(parsed.Password); score < a.Options.WeakBelow {
		st.findings = append(st.findings, Finding{Check: CheckWeak, Entry: name, Score: new(score)})
	}

	mac := hmac.New(sha256.New, st.key)
	mac.Write(parsed.Password)
	digest := [sha256.Size]byte(mac.Sum(nil))
	st.reuse[digest] = append(st.reuse[digest], name)

	if a.Ranges != nil {
		hash := pwned.Sum(parsed.Password)
		st.hashes[hash] = append(st.hashes[hash], name)
	}

	if parsed.HasURL && !parsed.HasTOTP {
		st.findings = append(st.findings, Finding{Check: CheckNoTOTP, Entry: name})
	}

	if when, ok := changed[name]; ok && a.Options.Now.Sub(when) > a.Options.MaxAge {
		st.findings = append(st.findings, Finding{Check: CheckOld, Entry: name, Changed: when})
	}

	return true
}

// minShared is how many entries make a password reused.
const minShared = 2

// reused names every entry that shares its password, with the others that
// share it.
func (st *state) reused() []Finding {
	var findings []Finding

	for _, group := range st.reuse {
		if len(group) < minShared {
			continue
		}

		for _, name := range group {
			others := slices.DeleteFunc(slices.Clone(group), func(other string) bool { return other == name })
			slices.Sort(others)
			findings = append(findings, Finding{Check: CheckReused, Entry: name, Shared: others})
		}
	}

	return findings
}

// leaked asks for each distinct prefix once, a few at a time.
func (a *Auditor) leaked(ctx context.Context, hashes map[pwned.Hash][]string) ([]Finding, error) {
	byPrefix := make(map[string][]pwned.Hash)
	for hash := range hashes {
		byPrefix[hash.Prefix()] = append(byPrefix[hash.Prefix()], hash)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	var (
		mu       sync.Mutex
		findings []Finding
		wg       sync.WaitGroup
	)

	slots := make(chan struct{}, max(a.Options.Concurrency, 1))

	for prefix, group := range byPrefix {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()

			counts, err := a.Ranges.Range(ctx, prefix)
			if err != nil {
				cancel(fmt.Errorf("looking up a hash prefix: %w", err))

				return
			}

			mu.Lock()
			defer mu.Unlock()

			for _, hash := range group {
				if seen := counts[hash.Suffix()]; seen > 0 {
					for _, name := range hashes[hash] {
						findings = append(findings, Finding{Check: CheckPwned, Entry: name, Seen: seen})
					}
				}
			}
		})
	}

	wg.Wait()

	err := context.Cause(ctx)
	if err != nil {
		return nil, fmt.Errorf("breach lookup: %w", err)
	}

	return findings, nil
}

func (st *state) clear() {
	clear(st.key)
	clear(st.reuse)
	clear(st.hashes)
}
