// Package strength rates passwords with zxcvbn, which estimates how many
// guesses an attacker with dictionaries and common patterns would need.
package strength

import (
	"unsafe"

	"github.com/ccojocar/zxcvbn-go"
)

// maxMeasured is how much of a password is rated. zxcvbn's own guidance: the
// first 100 characters decide the score, and longer input only costs time.
const maxMeasured = 100

// Zxcvbn scores passwords from 0 to 4.
type Zxcvbn struct{}

// Score rates password. The library takes a string; it is given a view of
// the bytes rather than a copy, so clearing the bytes clears what it read.
func (Zxcvbn) Score(password []byte) int {
	if len(password) == 0 {
		return 0
	}

	measured := password[:min(len(password), maxMeasured)]
	//nolint:gosec // a read-only view that does not outlive this call; a copy could not be cleared
	view := unsafe.String(&measured[0], len(measured))

	return zxcvbn.PasswordStrength(view, nil).Score
}
