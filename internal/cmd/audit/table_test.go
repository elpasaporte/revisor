package audit_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/elpasaporte/revisor/internal/cmd/audit"
	domain "github.com/elpasaporte/revisor/internal/domain/audit"
)

func TestDetail(t *testing.T) {
	t.Parallel()

	for want, finding := range map[string]domain.Finding{
		"seen 1 time in breaches":      {Check: domain.CheckPwned, Seen: 1},
		"same password as a, b":        {Check: domain.CheckReused, Shared: []string{"a", "b"}},
		"zxcvbn score 0 of 4":          {Check: domain.CheckWeak, Score: new(0)},
		"a URL but no one-time code":   {Check: domain.CheckNoTOTP},
		"unchanged since 2021-02-03":   {Check: domain.CheckOld, Changed: time.Date(2021, 2, 3, 0, 0, 0, 0, time.UTC)},
		"2 passkeys":                   {Check: domain.CheckPasskey, Passkeys: 2},
		"gopass failed: no secret key": {Check: domain.CheckUnreadable, Reason: "gopass failed: no secret key"},
	} {
		if got := audit.Detail(finding); got != want {
			t.Errorf("Detail(%+v) = %q, want %q", finding, got, want)
		}
	}
}

func TestTableWithNothingFound(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	err := audit.Table(&out, domain.Report{Entries: 1, Checked: 1, Breaches: true, Findings: nil})
	if err != nil {
		t.Fatal(err)
	}

	if got := out.String(); got != "1 entry audited, 1 with a password: nothing found\n" {
		t.Errorf("Table = %q", got)
	}
}
