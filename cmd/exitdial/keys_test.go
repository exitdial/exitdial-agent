package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"os"
	"regexp"
	"testing"

	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/update"
)

// pinnedKeyIDs are the ids (hex(sha256(raw public key))[:16]) of the embedded signing keys, written by the key
// ceremony's online step. Empty until then. Once set, a build
// whose keys differ from them, or miss one, fails here.
// keys-embed:begin
var pinnedKeyIDs = map[string]string{
	"release-primary": "c3c76e9edd52c0e0",
	"release-backup":  "6937f69906118f3e",
	"plan-primary":    "35922db4d06579c6",
	"plan-backup":     "54793b433e506d90",
	"config-primary":  "c0b0b599f80fbc83",
	"config-backup":   "f9221c0f31eece7a",
}

// keys-embed:end

func rawKey(t *testing.T, name, b64 string, spki bool) ed25519.PublicKey {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("%s: not base64", name)
	}
	if !spki {
		if len(b) != ed25519.PublicKeySize {
			t.Fatalf("%s: not a 32-byte key", name)
		}
		return b
	}
	k, err := x509.ParsePKIXPublicKey(b)
	pub, ok := k.(ed25519.PublicKey)
	if err != nil || !ok {
		t.Fatalf("%s: not an ed25519 SubjectPublicKeyInfo", name)
	}
	return pub
}

func TestEmbeddedKeys(t *testing.T) {
	src, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{"RELEASE_PUBKEY": update.ReleaseKey, "RELEASE_PUBKEY_BACKUP": update.ReleaseKeyBackup} {
		m := regexp.MustCompile(`(?m)^` + v + `="([^"]*)"$`).FindSubmatch(src)
		if m == nil || string(m[1]) != want {
			t.Errorf("install.sh %s differs from the agent's release key", v)
		}
	}
	embedded := map[string]struct {
		b64  string
		spki bool
	}{
		"release-primary": {update.ReleaseKey, true},
		"release-backup":  {update.ReleaseKeyBackup, true},
		"plan-primary":    {plan.ReleaseKey, false},
		"plan-backup":     {plan.BackupKey, false},
		"config-primary":  {remote.ConfigKey, false},
		"config-backup":   {remote.ConfigKeyBackup, false},
	}
	for name, e := range embedded {
		if e.b64 == "" {
			if len(pinnedKeyIDs) > 0 {
				t.Errorf("%s is not embedded, but the key ceremony pinned the keys", name)
			}
			continue
		}
		sum := sha256.Sum256(rawKey(t, name, e.b64, e.spki))
		id := hex.EncodeToString(sum[:])[:16]
		if want, ok := pinnedKeyIDs[name]; len(pinnedKeyIDs) > 0 && (!ok || id != want) {
			t.Errorf("%s: embedded key id %s, pinned %q", name, id, want)
		}
	}
	if remote.KeyID(rawKey(t, "config-primary", remote.ConfigKey, false)) != remote.ConfigKeyID {
		t.Error("ConfigKeyID does not match ConfigKey")
	}
}
