// Package gopass reads a store through the gopass binary. It never decrypts
// anything itself: gopass and gpg-agent do, as they do on the command line.
package gopass

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// ErrGopass is returned when gopass exits with an error.
var ErrGopass = errors.New("gopass failed")

// Runner runs gopass with args and returns what it wrote to stdout. The
// caller clears the bytes.
type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// Store lists and decrypts entries with a Runner.
type Store struct {
	runner Runner
}

// New returns a Store that runs gopass through runner.
func New(runner Runner) *Store {
	return &Store{runner: runner}
}

// List returns every entry name, as `gopass ls --flat` prints them.
func (s *Store) List(ctx context.Context) ([]string, error) {
	out, err := s.runner.Run(ctx, "ls", "--flat")
	if err != nil {
		return nil, fmt.Errorf("listing the store: %w", err)
	}

	var names []string

	for line := range strings.Lines(string(out)) {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}

	return names, nil
}

// Show returns the whole decrypted entry, exactly as stored: the password on
// the first line and the body after it. One call reads both, so each entry is
// decrypted once. The caller clears the bytes.
func (s *Store) Show(ctx context.Context, name string) ([]byte, error) {
	out, err := s.runner.Run(ctx, "show", "--nosync", "--nofuzzysearch", "--unsafe", "--noparsing", "--", name)
	if err != nil {
		return nil, fmt.Errorf("showing %s: %w", name, err)
	}

	return out, nil
}

// Path returns the directory of the root store, its git work tree.
func (s *Store) Path(ctx context.Context) (string, error) {
	out, err := s.runner.Run(ctx, "config", "mounts.path")
	if err != nil {
		return "", fmt.Errorf("reading the store path: %w", err)
	}

	return strings.TrimSpace(string(out)), nil
}

// Exec runs the gopass binary.
type Exec struct {
	// Binary is the gopass executable, a name on PATH or a path.
	Binary string
}

// maxStderr bounds how much of gopass's error output is kept for a message.
const maxStderr = 512

// Run starts gopass and reads its output into a buffer that is cleared
// whenever it grows, so no stale copy of a secret is left behind.
func (e Exec) Run(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, e.Binary, args...) //nolint:gosec // runs the gopass the user configured, never a shell
	cmd.Stderr = &stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("connecting to gopass: %w", err)
	}

	err = cmd.Start()
	if err != nil {
		return nil, fmt.Errorf("starting %s: %w", e.Binary, err)
	}

	out, readErr := ReadAll(stdout)
	waitErr := cmd.Wait()

	if readErr != nil || waitErr != nil {
		clear(out)

		message := strings.TrimSpace(stderr.String())
		if len(message) > maxStderr {
			message = message[:maxStderr]
		}

		return nil, fmt.Errorf("%w: %s: %w", ErrGopass, message, errors.Join(readErr, waitErr))
	}

	return out, nil
}

// initialBuffer is large enough for most entries, so the buffer rarely grows;
// when it must, it grows by growth times.
const (
	initialBuffer = 4096
	growth        = 2
)

// ReadAll reads r to the end like io.ReadAll, but clears each buffer it
// outgrows instead of leaving it to the garbage collector.
func ReadAll(r io.Reader) ([]byte, error) {
	buf := make([]byte, 0, initialBuffer)

	for {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), growth*cap(buf))
			copy(grown, buf)
			clear(buf)
			buf = grown
		}

		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]

		if errors.Is(err, io.EOF) {
			return buf, nil
		}

		if err != nil {
			return buf, fmt.Errorf("reading: %w", err)
		}
	}
}
