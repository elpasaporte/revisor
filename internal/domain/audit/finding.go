package audit

import "time"

// Check names one kind of finding.
type Check string

// The checks, in the order a report lists them.
const (
	CheckPwned      Check = "pwned"
	CheckReused     Check = "reused"
	CheckWeak       Check = "weak"
	CheckNoTOTP     Check = "no-totp"
	CheckOld        Check = "old"
	CheckPasskey    Check = "passkey"
	CheckUnreadable Check = "unreadable"
)

// Checks returns every check in report order.
func Checks() []Check {
	return []Check{CheckPwned, CheckReused, CheckWeak, CheckNoTOTP, CheckOld, CheckPasskey, CheckUnreadable}
}

func (c Check) rank() int {
	for i, check := range Checks() {
		if check == c {
			return i
		}
	}

	return len(Checks())
}

// Finding is one thing the audit found about one entry. Only the fields of
// its check are set.
type Finding struct {
	Check Check  `json:"check"`
	Entry string `json:"entry"`
	// Score is the strength of a weak password, 0 to 4.
	Score *int `json:"score,omitempty"`
	// Shared names the other entries with the same password.
	Shared []string `json:"shared,omitzero"`
	// Seen is how often a leaked password appears in Have I Been Pwned.
	Seen int `json:"seen,omitzero"`
	// Changed is when an old entry was last changed.
	Changed time.Time `json:"changed,omitzero"`
	// Passkeys is how many passkeys the entry holds.
	Passkeys int `json:"passkeys,omitzero"`
	// Reason says why an entry could not be read.
	Reason string `json:"reason,omitzero"`
}
