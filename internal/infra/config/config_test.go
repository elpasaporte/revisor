package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elpasaporte/revisor/internal/infra/config"
)

func write(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.toml")

	err := os.WriteFile(path, []byte(content), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := config.Load(filepath.Join(t.TempDir(), "missing.toml"), false)
	if err != nil {
		t.Fatal(err)
	}

	if cfg != config.Default() {
		t.Errorf("cfg = %+v, want the defaults", cfg)
	}
}

func TestLoadRequiredFileMissing(t *testing.T) {
	t.Parallel()

	_, err := config.Load(filepath.Join(t.TempDir(), "missing.toml"), true)
	if err == nil {
		t.Error("a missing file that was asked for is not an error")
	}
}

func TestLoadFileAndEnvironment(t *testing.T) {
	path := write(t, "max_age_days = 365\noffline = true\n\n[hibp]\ntimeout = \"3s\"\nurl = \"http://file\"\n")

	t.Setenv("REVISOR_HIBP__URL", "http://env")
	t.Setenv("REVISOR_WEAK_BELOW", "4")

	cfg, err := config.Load(path, true)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.MaxAgeDays != 365 || !cfg.Offline || cfg.WeakBelow != 4 {
		t.Errorf("cfg = %+v", cfg)
	}

	if cfg.HIBP.URL != "http://env" || cfg.HIBP.Timeout != 3*time.Second || cfg.HIBP.Concurrency != 4 {
		t.Errorf("cfg.HIBP = %+v", cfg.HIBP)
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")

	if got := config.DefaultPath(); got != "/xdg/revisor/config.toml" {
		t.Errorf("DefaultPath = %s", got)
	}
}

func TestExampleMatchesDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := config.Load(filepath.Join("..", "..", "..", "configs", "config.example.toml"), true)
	if err != nil {
		t.Fatal(err)
	}

	if cfg != config.Default() {
		t.Errorf("configs/config.example.toml = %+v, want the defaults %+v", cfg, config.Default())
	}
}
