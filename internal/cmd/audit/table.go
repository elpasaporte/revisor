package audit

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/elpasaporte/revisor/internal/domain/audit"
)

// Table writes report as an aligned table and a summary line.
func Table(w io.Writer, report audit.Report) error {
	var b strings.Builder

	if len(report.Findings) > 0 {
		rows := make([][3]string, 0, len(report.Findings)+1)
		rows = append(rows, [3]string{"CHECK", "ENTRY", "DETAIL"})

		for _, f := range report.Findings {
			rows = append(rows, [3]string{string(f.Check), f.Entry, Detail(f)})
		}

		checkWidth, entryWidth := 0, 0
		for _, row := range rows {
			checkWidth = max(checkWidth, utf8.RuneCountInString(row[0]))
			entryWidth = max(entryWidth, utf8.RuneCountInString(row[1]))
		}

		for _, row := range rows {
			fmt.Fprintf(&b, "%-*s  %-*s  %s\n", checkWidth, row[0], entryWidth, row[1], row[2])
		}

		b.WriteString("\n")
	}

	b.WriteString(Summary(report) + "\n")

	_, err := io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("writing the report: %w", err)
	}

	return nil
}

// Detail says what a finding means in a few words.
func Detail(f audit.Finding) string {
	switch f.Check {
	case audit.CheckPwned:
		return "seen " + plural(f.Seen, "time", "times") + " in breaches"
	case audit.CheckReused:
		return "same password as " + strings.Join(f.Shared, ", ")
	case audit.CheckWeak:
		score := 0
		if f.Score != nil {
			score = *f.Score
		}

		return fmt.Sprintf("zxcvbn score %d of 4", score)
	case audit.CheckNoTOTP:
		return "a URL but no one-time code"
	case audit.CheckOld:
		return "unchanged since " + f.Changed.Format("2006-01-02")
	case audit.CheckPasskey:
		return plural(f.Passkeys, "passkey", "passkeys")
	case audit.CheckUnreadable:
		return f.Reason
	}

	return ""
}

// Summary is one line with what was audited and how many findings each check
// has.
func Summary(report audit.Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "%s audited, %d with a password", plural(report.Entries, "entry", "entries"), report.Checked)

	if !report.Breaches {
		b.WriteString(", breach lookup skipped")
	}

	var counts []string

	for _, check := range audit.Checks() {
		if n := report.Count(check); n > 0 {
			counts = append(counts, fmt.Sprintf("%s %d", check, n))
		}
	}

	if len(counts) == 0 {
		b.WriteString(": nothing found")
	} else {
		b.WriteString(": " + strings.Join(counts, ", "))
	}

	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}

	return strconv.Itoa(n) + " " + many
}
