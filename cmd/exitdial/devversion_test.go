package main

import (
	"strings"
	"testing"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/update"
)

// A build without -X main.version (go build, go run, a session's local build) must say it is a development build:
// the service counts «0.0.0-dev» apart from releases, and every release is newer than it.
func TestDevBuildVersion(t *testing.T) {
	if devVersion != "0.0.0-dev" {
		t.Fatalf("devVersion = %q", devVersion)
	}
	if ua := (&api.Client{Version: devVersion}).UserAgent(); !strings.HasPrefix(ua, "exitdial/0.0.0-dev") {
		t.Fatalf("user agent %q", ua)
	}
	for _, rel := range []string{"0.2.0", "0.4.1", "1.0.0"} {
		if !update.Newer(rel, devVersion) {
			t.Errorf("release %s should be newer than %s", rel, devVersion)
		}
	}
}
