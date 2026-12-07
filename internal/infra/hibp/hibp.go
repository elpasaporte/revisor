// Package hibp asks Have I Been Pwned's Pwned Passwords range API which
// password hashes it has seen.
package hibp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/elpasaporte/revisor/internal/domain/pwned"
)

var (
	// ErrPrefix is returned for anything that is not a five-character hex
	// prefix; nothing longer is ever sent.
	ErrPrefix = errors.New("not a hash prefix")
	// ErrStatus is returned when the API answers with anything but 200.
	ErrStatus = errors.New("unexpected status")
)

// DefaultURL is the public API.
const DefaultURL = "https://api.pwnedpasswords.com"

// maxBody bounds a response; a padded range is around 40 KiB.
const maxBody = 4 << 20

// Client queries the range endpoint.
type Client struct {
	// BaseURL is the API root, without the `/range` path.
	BaseURL string
	// HTTP sends the requests.
	HTTP *http.Client
	// UserAgent names the client, as the API asks.
	UserAgent string
}

// Range returns every hash suffix the API knows under prefix with how often
// it was seen. It asks for padding, so the size of the answer does not tell
// an observer the prefix.
func (c *Client) Range(ctx context.Context, prefix string) (map[string]int, error) {
	if !pwned.IsPrefix(prefix) {
		return nil, fmt.Errorf("%w: %d characters", ErrPrefix, len(prefix))
	}

	url := strings.TrimSuffix(c.BaseURL, "/") + "/range/" + strings.ToUpper(prefix)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("building the request: %w", err)
	}

	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", c.UserAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("querying the range API: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // the body is only read; closing it cannot lose data

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s", ErrStatus, resp.Status)
	}

	counts, err := pwned.ParseRange(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("reading the range: %w", err)
	}

	return counts, nil
}
