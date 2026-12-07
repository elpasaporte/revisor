package hibp_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elpasaporte/revisor/internal/infra/hibp"
)

const userAgent = "revisor/test"

func TestRange(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/range/5BAA6" || r.Header.Get("Add-Padding") != "true" || r.Header.Get("User-Agent") != userAgent {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		_, err := fmt.Fprint(w, "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n")
		if err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)

	client := &hibp.Client{BaseURL: server.URL + "/", HTTP: server.Client(), UserAgent: userAgent}

	counts, err := client.Range(t.Context(), "5baa6")
	if err != nil {
		t.Fatal(err)
	}

	if len(counts) != 1 || counts["1E4C9B93F3F0682250B6CF8331B7EE68FD8"] != 3 {
		t.Errorf("counts = %v", counts)
	}
}

func TestRangeStatus(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	t.Cleanup(server.Close)

	client := &hibp.Client{BaseURL: server.URL, HTTP: server.Client(), UserAgent: userAgent}

	_, err := client.Range(t.Context(), "5BAA6")
	if !errors.Is(err, hibp.ErrStatus) {
		t.Errorf("err = %v", err)
	}
}

func TestRangeRefusesMoreThanAPrefix(t *testing.T) {
	t.Parallel()

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	t.Cleanup(server.Close)

	client := &hibp.Client{BaseURL: server.URL, HTTP: server.Client(), UserAgent: userAgent}

	for _, prefix := range []string{"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", "5BAA", "hunte"} {
		_, err := client.Range(t.Context(), prefix)
		if !errors.Is(err, hibp.ErrPrefix) {
			t.Errorf("Range(%q) err = %v", prefix, err)
		}
	}

	if requests != 0 {
		t.Errorf("%d requests were sent", requests)
	}
}
