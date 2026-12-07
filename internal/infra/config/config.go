// Package config loads revisor's settings: built-in defaults, then a TOML
// file, then `REVISOR_` environment variables. Flags are applied last by the
// command.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/toml/v2"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
)

// envPrefix starts every environment variable revisor reads; `__` separates
// nested keys, as in REVISOR_HIBP__URL.
const envPrefix = "REVISOR_"

// Config is every setting.
type Config struct {
	// Gopass is the gopass executable.
	Gopass string `json:"gopass" koanf:"gopass"`
	// Git is the git executable.
	Git string `json:"git" koanf:"git"`
	// Store is the root store's directory; empty asks gopass.
	Store string `json:"store" koanf:"store"`
	// MaxAgeDays is how many days a password may go unchanged.
	MaxAgeDays int `json:"max_age_days" koanf:"max_age_days"`
	// WeakBelow is the lowest zxcvbn score (0 to 4) that is not weak.
	WeakBelow int `json:"weak_below" koanf:"weak_below"`
	// Offline skips the Have I Been Pwned lookup.
	Offline bool `json:"offline" koanf:"offline"`
	// HIBP configures the Have I Been Pwned lookup.
	HIBP HIBP `json:"hibp" koanf:"hibp"`
}

// HIBP configures the Have I Been Pwned lookup.
type HIBP struct {
	// URL is the API root.
	URL string `json:"url" koanf:"url"`
	// Timeout bounds one request.
	Timeout time.Duration `json:"timeout" koanf:"timeout"`
	// Concurrency is how many requests run at once.
	Concurrency int `json:"concurrency" koanf:"concurrency"`
}

// Default returns the built-in settings.
func Default() Config {
	return Config{
		Gopass:     "gopass",
		Git:        "git",
		Store:      "",
		MaxAgeDays: 730, //nolint:mnd // two years
		WeakBelow:  3,   //nolint:mnd // zxcvbn's "safely unguessable" starts at 3
		Offline:    false,
		HIBP: HIBP{
			URL:         "https://api.pwnedpasswords.com",
			Timeout:     10 * time.Second, //nolint:mnd // generous for a 40 KiB response
			Concurrency: 4,                //nolint:mnd // polite to a free API
		},
	}
}

// DefaultPath is where the file is read from when no path is given:
// $XDG_CONFIG_HOME/revisor/config.toml, else ~/.config/revisor/config.toml.
func DefaultPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}

		base = filepath.Join(home, ".config")
	}

	return filepath.Join(base, "revisor", "config.toml")
}

// Load layers the defaults, the file at path and the environment. A missing
// file is an error only when required is true.
func Load(path string, required bool) (Config, error) {
	k := koanf.New(".")

	err := k.Load(structs.Provider(Default(), "koanf"), nil)
	if err != nil {
		return Config{}, fmt.Errorf("loading defaults: %w", err)
	}

	if path != "" {
		err = k.Load(file.Provider(path), toml.Parser())
		if err != nil && (required || !errors.Is(err, fs.ErrNotExist)) {
			return Config{}, fmt.Errorf("loading %s: %w", path, err)
		}
	}

	err = k.Load(env.Provider(".", env.Opt{
		Prefix: envPrefix,
		// koanf's TransformFunc signature returns any.
		TransformFunc: func(key, value string) (string, any) {
			return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(key, envPrefix)), "__", "."), value
		},
		EnvironFunc: os.Environ,
	}), nil)
	if err != nil {
		return Config{}, fmt.Errorf("loading the environment: %w", err)
	}

	var cfg Config

	err = k.Unmarshal("", &cfg)
	if err != nil {
		return Config{}, fmt.Errorf("reading the settings: %w", err)
	}

	return cfg, nil
}
