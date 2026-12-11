package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// Sites refuse an old browser outright (Codeberg answered 403 "Access denied, old Chrome version." to Chrome 131 in
// December 2026), so BrowserUA must follow Chrome's stable release. Chrome ships a major version every four weeks:
// 131 on 2024-11-12, so the expected major is 131 + weeks/4 since then. This fails once BrowserUA is a year
// (13 releases) behind: take the stable version from
// https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions and keep the reduced form
// "Chrome/<major>.0.0.0".
func TestBrowserUAIsRecent(t *testing.T) {
	m := regexp.MustCompile(`Chrome/(\d+)\.0\.0\.0 Safari/537\.36$`).FindStringSubmatch(BrowserUA)
	if m == nil {
		t.Fatalf("BrowserUA %q is not Chrome's reduced User-Agent", BrowserUA)
	}
	major, _ := strconv.Atoi(m[1])
	base := time.Date(2024, 11, 12, 0, 0, 0, 0, time.UTC)
	expected := 131 + int(time.Since(base).Hours()/24/28)
	if major < expected-13 {
		t.Errorf("BrowserUA says Chrome %d; Chrome stable is about %d by now: update it (see the comment above)", major, expected)
	}
	if major > expected+3 {
		t.Errorf("BrowserUA says Chrome %d, ahead of the stable release (about %d)", major, expected)
	}
}

// Chrome's client hints name the same version as the User-Agent, and go away when a step speaks as another client.
func TestClientHints(t *testing.T) {
	major := regexp.MustCompile(`Chrome/(\d+)\.`).FindStringSubmatch(BrowserUA)[1]
	if want := `"Google Chrome";v="` + major + `", "Chromium";v="` + major + `", "Not_A Brand";v="99"`; BrowserHeaders().Get("Sec-Ch-Ua") != want {
		t.Errorf("Sec-Ch-Ua = %q, want %q", BrowserHeaders().Get("Sec-Ch-Ua"), want)
	}
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer srv.Close()
	c := NewClient(ClientOptions{})
	for _, tc := range []struct {
		name  string
		req   Req
		hints bool
	}{
		{"browser", Req{URL: srv.URL}, true},
		{"own User-Agent", Req{URL: srv.URL, Header: http.Header{"User-Agent": {"okhttp/4.12.0"}}}, false},
		{"bare", Req{URL: srv.URL, NoBrowserHeaders: true}, false},
	} {
		if _, err := c.Do(context.Background(), tc.req); err != nil {
			t.Fatal(err)
		}
		if has := got.Get("Sec-Ch-Ua") != ""; has != tc.hints {
			t.Errorf("%s: Sec-Ch-Ua sent = %v, want %v", tc.name, has, tc.hints)
		}
	}
}
