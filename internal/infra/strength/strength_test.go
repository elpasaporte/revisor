package strength_test

import (
	"testing"

	"github.com/elpasaporte/revisor/internal/infra/strength"
)

func TestScore(t *testing.T) {
	t.Parallel()

	for password, want := range map[string]int{
		"":                          0,
		"password":                  0,
		"qwerty123":                 0,
		"vK8#q2!Lm9@zR4$wT7^p":      4,
		"glass ferret quarry lunar": 4,
	} {
		if got := (strength.Zxcvbn{}).Score([]byte(password)); got != want {
			t.Errorf("Score(%q) = %d, want %d", password, got, want)
		}
	}
}
