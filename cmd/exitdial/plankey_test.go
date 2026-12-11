package main

import (
	"bytes"
	"strings"
	"testing"

	"exitdial.com/checker/internal/brand"
)

// The service sends the plan only with a key: a first run without an account fetches the
// install key from whoami before the plan, and an account key from the environment is sent instead.
func TestPlanRequestCarriesAKey(t *testing.T) {
	f := newFakeAPI(t)
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--json", "--timeout", "2s", "--only", "netflix"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
	f.mu.Lock()
	first, classify := f.planAuth[0], f.classAuth[0]
	f.mu.Unlock()
	if first != "|ik1.0123456789abcdef01.0123456789abcdef|only=netflix" {
		t.Errorf("first plan request: %q, want the install key from whoami and the wanted service", first)
	}
	if classify != "|ik1.0123456789abcdef01.0123456789abcdef" {
		t.Errorf("classify: %q, want the same install key", classify)
	}
}

func TestPlanRequestSendsTheAccountKey(t *testing.T) {
	f := newFakeAPI(t)
	t.Setenv(brand.KeyEnv, "edk_test_account_key")
	var out, errb bytes.Buffer
	if code := run([]string{"list"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d\n%s", code, errb.String())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.planAuth) != 1 || f.planAuth[0] != "Bearer edk_test_account_key||" {
		t.Errorf("plan requests: %q, want one with the account key and no ?only", f.planAuth)
	}
	if strings.Contains(errb.String(), "without an account key") {
		t.Errorf("a full plan printed the sample note: %s", errb.String())
	}
}
