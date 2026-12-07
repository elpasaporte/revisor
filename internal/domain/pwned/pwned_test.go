package pwned_test

import (
	"strings"
	"testing"

	"github.com/elpasaporte/revisor/internal/domain/pwned"
)

func TestHash(t *testing.T) {
	t.Parallel()

	// SHA-1 of "password": 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
	hash := pwned.Sum([]byte("password"))

	if got := hash.Prefix(); got != "5BAA6" {
		t.Errorf("prefix = %s", got)
	}

	if got := hash.Suffix(); got != "1E4C9B93F3F0682250B6CF8331B7EE68FD8" {
		t.Errorf("suffix = %s", got)
	}
}

func TestIsPrefix(t *testing.T) {
	t.Parallel()

	for prefix, want := range map[string]bool{
		"5BAA6":  true,
		"abcde":  true,
		"5BAA":   false,
		"5BAA61": false,
		"5BAG6":  false,
		"":       false,
	} {
		if got := pwned.IsPrefix(prefix); got != want {
			t.Errorf("IsPrefix(%q) = %v, want %v", prefix, got, want)
		}
	}
}

func TestParseRange(t *testing.T) {
	t.Parallel()

	body := "1E4C9B93F3F0682250B6CF8331B7EE68FD8:10434004\r\n" +
		"0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n" + // padding
		"00d4f6e8fa6eecad2a3aa415eec418d38ec:2\r\n" +
		"garbage\r\n"

	counts, err := pwned.ParseRange(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]int{
		"1E4C9B93F3F0682250B6CF8331B7EE68FD8": 10434004,
		"00D4F6E8FA6EECAD2A3AA415EEC418D38EC": 2,
	}

	if len(counts) != len(want) {
		t.Fatalf("counts = %v, want %v", counts, want)
	}

	for suffix, n := range want {
		if counts[suffix] != n {
			t.Errorf("counts[%s] = %d, want %d", suffix, counts[suffix], n)
		}
	}
}
