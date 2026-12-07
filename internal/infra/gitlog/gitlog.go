// Package gitlog reads when each entry of a store was last changed from the
// store's git history.
package gitlog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ErrGit is returned when git exits with an error.
var ErrGit = errors.New("git failed")

// History reads the log of the git repository at Dir.
type History struct {
	// Git is the git executable.
	Git string
	// Dir is the store's work tree.
	Dir string
}

// commitMark starts the line git prints for each commit; a NUL cannot start a
// file name. git is asked for it as %x00, since an argument cannot hold a NUL.
const (
	commitMark   = "\x00"
	commitFormat = "--format=%x00%ct"
)

// LastChanged walks the log once, newest first, and keeps the first time it
// meets each `<name>.gpg`.
func (h History) LastChanged(ctx context.Context) (map[string]time.Time, error) {
	var stdout, stderr bytes.Buffer

	//nolint:gosec // runs the git the user configured; every argument but Dir is fixed
	cmd := exec.CommandContext(ctx, h.Git,
		"-C", h.Dir, "-c", "core.quotePath=false",
		"log", "--no-renames", "--name-only", commitFormat,
		"--", "*.gpg",
	)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrGit, strings.TrimSpace(stderr.String()), err)
	}

	return Parse(&stdout)
}

// Parse reads the output of the log command LastChanged runs.
func Parse(log *bytes.Buffer) (map[string]time.Time, error) {
	changed := make(map[string]time.Time)

	var current time.Time

	scanner := bufio.NewScanner(log)
	for scanner.Scan() {
		line := scanner.Text()

		if stamp, ok := strings.CutPrefix(line, commitMark); ok {
			seconds, err := strconv.ParseInt(stamp, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("reading commit time %q: %w", stamp, err)
			}

			current = time.Unix(seconds, 0)

			continue
		}

		name, ok := strings.CutSuffix(line, ".gpg")
		if !ok {
			continue
		}

		if _, seen := changed[name]; !seen {
			changed[name] = current
		}
	}

	err := scanner.Err()
	if err != nil {
		return nil, fmt.Errorf("reading the log: %w", err)
	}

	return changed, nil
}
