// Package entry reads the parts of a decrypted gopass entry that the audit
// needs, without copying the secret.
//
// A gopass entry is the password on the first line and a body after it: `key:
// value` lines, gopass's YAML after a `---` line, `otpauth://` URIs, and the
// `passkey: <json>` lines gopass 1.17.6 writes for each passkey.
package entry

import (
	"bytes"
)

// Entry is what the audit knows about one decrypted entry.
type Entry struct {
	// Password is the first line. It aliases the bytes given to Parse, so it is
	// cleared when they are; it is empty for an entry with no password.
	Password []byte
	// HasURL is true when the body has a `url` or `website` field.
	HasURL bool
	// HasTOTP is true when the entry carries a one-time-code secret.
	HasTOTP bool
	// Passkeys counts the `passkey:` lines.
	Passkeys int
}

const (
	otpauthScheme = "otpauth://"
	passkeyKey    = "passkey"
)

// Parse reads raw, the full decrypted text of an entry. It copies nothing:
// Password points into raw.
func Parse(raw []byte) Entry {
	first, body, _ := bytes.Cut(raw, []byte("\n"))
	first = bytes.TrimSuffix(first, []byte("\r"))

	var parsed Entry

	// A passkey line is never a password, even on the first line.
	if isPasskeyLine(first) {
		parsed.Passkeys++
	} else {
		parsed.Password = first
	}

	for line := range bytes.Lines(body) {
		parsed.read(bytes.TrimSpace(line))
	}

	return parsed
}

func (e *Entry) read(line []byte) {
	if hasPrefixFold(line, otpauthScheme) {
		e.HasTOTP = true

		return
	}

	key, _, found := bytes.Cut(line, []byte(":"))
	if !found {
		return
	}

	switch string(bytes.ToLower(bytes.TrimSpace(key))) {
	case "url", "website":
		e.HasURL = true
	case "totp", "otpauth":
		e.HasTOTP = true
	case passkeyKey:
		e.Passkeys++
	}
}

func isPasskeyLine(line []byte) bool {
	key, _, found := bytes.Cut(line, []byte(":"))

	return found && bytes.EqualFold(bytes.TrimSpace(key), []byte(passkeyKey))
}

func hasPrefixFold(line []byte, prefix string) bool {
	return len(line) >= len(prefix) && bytes.EqualFold(line[:len(prefix)], []byte(prefix))
}
