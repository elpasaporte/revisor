package entry_test

import (
	"testing"

	"github.com/elpasaporte/revisor/internal/domain/entry"
)

const hunter2 = "hunter2"

func TestParse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		raw      string
		password string
		url      bool
		totp     bool
		passkeys int
	}{
		{name: "password only", raw: hunter2, password: hunter2},
		{name: "crlf", raw: hunter2 + "\r\nurl: https://example.com\r\n", password: hunter2, url: true},
		{name: "key value body", raw: "pw\nuser: alice\nURL: https://example.com\n", password: "pw", url: true},
		{
			name: "yaml body", raw: "pw\n---\nwebsite: example.com\ntotp: JBSWY3DPEHPK3PXP\n",
			password: "pw", url: true, totp: true,
		},
		{
			name: "otpauth line", raw: "pw\nurl: x\nOTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP\n",
			password: "pw", url: true, totp: true,
		},
		{name: "otpauth field", raw: "pw\notpauth: //totp/x?secret=A\n", password: "pw", totp: true},
		{name: "passkeys", raw: "\npasskey: {\"v\":1}\npasskey: {\"v\":1}\n", passkeys: 2},
		{name: "passkey on the first line", raw: "passkey: {\"v\":1}\n", passkeys: 1},
		{name: "url in free text is not a field", raw: "pw\nsee https://example.com\n", password: "pw"},
		{name: "empty", raw: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := entry.Parse([]byte(tt.raw))

			if string(got.Password) != tt.password {
				t.Errorf("password = %q, want %q", got.Password, tt.password)
			}

			if got.HasURL != tt.url || got.HasTOTP != tt.totp || got.Passkeys != tt.passkeys {
				t.Errorf("url, totp, passkeys = %v, %v, %d; want %v, %v, %d",
					got.HasURL, got.HasTOTP, got.Passkeys, tt.url, tt.totp, tt.passkeys)
			}
		})
	}
}

func TestParseAliasesInput(t *testing.T) {
	t.Parallel()

	raw := []byte(hunter2 + "\nurl: x\n")
	parsed := entry.Parse(raw)

	clear(raw)

	for _, b := range parsed.Password {
		if b != 0 {
			t.Fatalf("password %q survived clearing the input", parsed.Password)
		}
	}
}
