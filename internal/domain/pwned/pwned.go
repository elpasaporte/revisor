// Package pwned holds the k-anonymity side of Have I Been Pwned's range API:
// only the first five hex characters of a password's SHA-1 are sent, and the
// answer is matched here.
package pwned

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // the range API is keyed by SHA-1; it is a lookup, not a protection
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// PrefixLength is how many hex characters of the hash leave the machine.
const PrefixLength = 5

// Hash is the SHA-1 of a password.
type Hash [sha1.Size]byte

// Sum hashes password.
func Sum(password []byte) Hash {
	return sha1.Sum(password) //nolint:gosec // see the import
}

// Prefix is the part of the hash sent to the API, in upper-case hex.
func (h Hash) Prefix() string {
	return h.hex()[:PrefixLength]
}

// Suffix is the part of the hash that stays local, in upper-case hex; the API
// answers with suffixes in this form.
func (h Hash) Suffix() string {
	return h.hex()[PrefixLength:]
}

func (h Hash) hex() string {
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// IsPrefix reports whether s has the shape of a prefix: five hex characters.
func IsPrefix(s string) bool {
	if len(s) != PrefixLength {
		return false
	}

	_, err := hex.DecodeString(s + "0")

	return err == nil
}

// ParseRange reads a range response: one `SUFFIX:COUNT` line per hash under
// the prefix. Lines with a count of 0 are the padding the API adds when asked,
// and are dropped. Suffixes are returned in upper case.
func ParseRange(r io.Reader) (map[string]int, error) {
	counts := make(map[string]int)
	scanner := bufio.NewScanner(r)

	for scanner.Scan() {
		suffix, count, found := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if !found {
			continue
		}

		n, err := strconv.Atoi(count)
		if err != nil || n <= 0 {
			continue
		}

		counts[strings.ToUpper(suffix)] = n
	}

	err := scanner.Err()
	if err != nil {
		return nil, fmt.Errorf("reading range response: %w", err)
	}

	return counts, nil
}
