package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"exitdial.com/checker/internal/brand"
)

// The opt-out from the service's daily statistics: classify carries X-Exitdial-Stats: off with
// EXITDIAL_NO_STATS=1 or DO_NOT_TRACK=1, and nothing otherwise.
func TestClassifyStatsOptOut(t *testing.T) {
	for _, tc := range []struct {
		name, env, val, want string
	}{
		{"default", "", "", ""},
		{"no-stats", brand.NoStatsEnv, "1", "off"},
		{"do-not-track", "DO_NOT_TRACK", "1", "off"},
		{"do-not-track-0", "DO_NOT_TRACK", "0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(brand.NoStatsEnv, "")
			t.Setenv("DO_NOT_TRACK", "")
			if tc.env != "" {
				t.Setenv(tc.env, tc.val)
			}
			got := "unset"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("X-Exitdial-Stats")
				_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			}))
			defer srv.Close()
			c := &Client{Base: srv.URL, Version: "0.0.0", HTTP: srv.Client()}
			_ = c.doAuth(context.Background(), http.MethodPost, "/api/v1/classify", []byte("{}"), &struct{}{}, true)
			if got != tc.want {
				t.Fatalf("X-Exitdial-Stats = %q, want %q", got, tc.want)
			}
		})
	}
}
