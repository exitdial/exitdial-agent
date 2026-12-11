package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{
		{"0.3.1", "0.3.0", true}, {"0.3.0", "0.3.0", false}, {"0.2.9", "0.3.0", false},
		{"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.3.0", "0.3.0-dev", true},
		{"0.3.0", "v0.2.5", true}, {"0.3.1-rc1", "0.3.0", false}, {"../0.4.0", "0.3.0", false},
		{"0.4.0", "dev", false}, {"", "0.3.0", false},
	} {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.latest, c.current, got)
		}
	}
}

type release struct {
	srv    *httptest.Server
	files  map[string][]byte
	gets   []string
	agents []string
}

// newRelease serves a signed release of version on 127.0.0.1 and trusts its key.
func newRelease(t *testing.T, version string, bin []byte) (*release, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	TestKey(pub)
	t.Cleanup(func() { TestKey(nil) })
	old := Asset
	Asset = func() string { return "exitdial-linux-amd64" }
	t.Cleanup(func() { Asset = old })
	sum := sha256.Sum256(bin)
	sums := []byte(fmt.Sprintf("%x  exitdial-linux-amd64\n%x  exitdial-linux-arm64\n", sum, sha256.Sum256([]byte("other"))))
	r := &release{files: map[string][]byte{
		"exitdial-linux-amd64": bin, "checksums.txt": sums, "checksums.txt.sig": ed25519.Sign(priv, sums),
	}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.gets = append(r.gets, req.URL.Path)
		r.agents = append(r.agents, req.UserAgent())
		if req.URL.Path == "/dl/latest/VERSION" {
			if b, ok := r.files["VERSION"]; ok {
				w.Write(b)
				return
			}
		}
		name, ok := strings.CutPrefix(req.URL.Path, "/dl/"+version+"/")
		b, found := r.files[name]
		if !ok || !found {
			http.NotFound(w, req)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(r.srv.Close)
	oldBase := Base
	Base = r.srv.URL + "/dl"
	t.Cleanup(func() { Base = oldBase })
	return r, priv
}

func TestStageAndVerify(t *testing.T) {
	bin := []byte("#!/bin/sh\necho exitdial 0.3.1\n")
	r, priv := newRelease(t, "0.3.1", bin)
	dir := t.TempDir()
	if err := Stage(context.Background(), dir, "0.3.1"); err != nil {
		t.Fatal(err)
	}
	st, err := Verify(dir)
	if err != nil || st.Version != "0.3.1" || string(st.Binary) != string(bin) {
		t.Fatalf("%+v %v", st, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != Dir {
		t.Fatalf("left behind: %v", entries)
	}

	// what the (less trusted) agent left is checked again
	stage := filepath.Join(dir, Dir)
	tamper := func(name string, b []byte) {
		t.Helper()
		if err := Stage(context.Background(), dir, "0.3.1"); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(stage, name), b, 0o600)
	}
	for name, b := range map[string][]byte{
		"exitdial":          []byte("#!/bin/sh\necho evil\n"),
		"checksums.txt":     []byte(strings.Replace(string(r.files["checksums.txt"]), "  exitdial-linux-arm64", "  exitdial-linux-arm6x", 1)),
		"checksums.txt.sig": make([]byte, ed25519.SignatureSize),
		"version":           []byte("../9.9.9\n"),
	} {
		tamper(name, b)
		if _, err := Verify(dir); err == nil {
			t.Errorf("tampered %s accepted", name)
		}
	}
	Clear(dir)
	if _, err := Verify(dir); err == nil {
		t.Fatal("nothing staged, still verified")
	}

	// downloads that do not verify stage nothing
	r.files["exitdial-linux-amd64"] = []byte("swapped")
	if err := Stage(context.Background(), dir, "0.3.1"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("swapped binary: %v", err)
	}
	r.files["checksums.txt.sig"] = ed25519.Sign(priv, []byte("something else"))
	if err := Stage(context.Background(), dir, "0.3.1"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("bad signature: %v", err)
	}
	if err := Stage(context.Background(), dir, "0.3.1/../x"); err == nil {
		t.Fatal("odd version accepted")
	}
	if _, err := os.Stat(stage); err == nil {
		t.Fatal("staged after a refused download")
	}
	// no key in the build: nothing at all is downloaded (a release build has keys: blank them for this case)
	TestKey(nil)
	oldP, oldB := ReleaseKey, ReleaseKeyBackup
	ReleaseKey, ReleaseKeyBackup = "", ""
	t.Cleanup(func() { ReleaseKey, ReleaseKeyBackup = oldP, oldB })
	n := len(r.gets)
	if err := Stage(context.Background(), dir, "0.3.1"); err != ErrNoKey || len(r.gets) != n {
		t.Fatalf("without a key: %v, %d downloads", err, len(r.gets)-n)
	}
	// plain http elsewhere than loopback is refused
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	TestKey(pub)
	Base = "http://203.0.113.9/dl"
	if err := Stage(context.Background(), dir, "0.3.1"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("http base: %v", err)
	}
}

func TestReleaseKeyFormat(t *testing.T) {
	// ReleaseKey takes the same value as install.sh's RELEASE_PUBKEY (the PEM body of the SPKI)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	old := ReleaseKey
	t.Cleanup(func() { ReleaseKey = old })
	ReleaseKey = base64.StdEncoding.EncodeToString(der)
	k, err := key()
	if err != nil || !k.Equal(pub) {
		t.Fatal(k, err)
	}
	ReleaseKey = ""
	if _, err := key(); err != ErrNoKey {
		t.Fatal(err)
	}
}

// A release signed by the backup key verifies too; one signed by neither does not.
func TestBackupReleaseKey(t *testing.T) {
	spki := func(p ed25519.PublicKey) string {
		der, _ := x509.MarshalPKIXPublicKey(p)
		return base64.StdEncoding.EncodeToString(der)
	}
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	_, priv3, _ := ed25519.GenerateKey(rand.Reader)
	oldT, oldP, oldB := testKey, ReleaseKey, ReleaseKeyBackup
	t.Cleanup(func() { testKey, ReleaseKey, ReleaseKeyBackup = oldT, oldP, oldB })
	testKey, ReleaseKey = nil, spki(pub1)
	sums := []byte(strings.Repeat("a", 64) + "  " + Asset() + "\n")
	if Asset() == "" {
		sums = []byte(strings.Repeat("a", 64) + "  x\n")
	}
	name := strings.Fields(string(sums))[1]
	if _, err := verify(sums, ed25519.Sign(priv2, sums), name); err == nil {
		t.Fatal("backup key not set, yet accepted")
	}
	ReleaseKeyBackup = spki(pub2)
	if _, err := verify(sums, ed25519.Sign(priv2, sums), name); err != nil {
		t.Fatal("backup-signed release refused:", err)
	}
	if _, err := verify(sums, ed25519.Sign(priv3, sums), name); err == nil {
		t.Fatal("release signed by an unknown key accepted")
	}
}

func TestLatestAndDownload(t *testing.T) {
	bin := []byte("binary 0.3.1")
	r, _ := newRelease(t, "0.3.1", bin)
	oldUA := UserAgent
	UserAgent = "exitdial/0.3.0 (+https://exitdial.com)"
	t.Cleanup(func() { UserAgent = oldUA })
	ctx := context.Background()
	if _, err := Latest(ctx); err == nil {
		t.Fatal("no VERSION file, still a version")
	}
	for body, want := range map[string]string{"0.3.1\n": "0.3.1", "0.3.1": "0.3.1", "<html>": "", "0.3.1-rc1\n": "", "9.9.9\n" + strings.Repeat("x", 100): ""} {
		r.files["VERSION"] = []byte(body)
		v, err := Latest(ctx)
		if v != want || (want == "") != (err != nil) {
			t.Errorf("VERSION %q: %q %v", body, v, err)
		}
	}
	var out strings.Builder
	if err := Download(ctx, "0.3.1", "exitdial-linux-amd64", &out); err != nil || out.String() != string(bin) {
		t.Fatalf("download: %v %q", err, out.String())
	}
	if err := Download(ctx, "0.3.1", "exitdial-darwin-arm64", &out); err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Fatalf("unlisted asset: %v", err)
	}
	r.files["exitdial-linux-amd64"] = []byte("swapped")
	if err := Download(ctx, "0.3.1", "exitdial-linux-amd64", io.Discard); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("swapped binary: %v", err)
	}
	for _, ua := range r.agents {
		if ua != UserAgent {
			t.Fatalf("User-Agent %q", ua)
		}
	}
}

func TestCLIAsset(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"linux", "amd64"}: "exitdial-linux-amd64", {"linux", "arm"}: "exitdial-linux-armv7", {"darwin", "arm64"}: "exitdial-darwin-arm64",
		{"freebsd", "amd64"}: "exitdial-freebsd-amd64", {"windows", "amd64"}: "exitdial-windows-amd64.exe",
		{"windows", "arm64"}: "", {"linux", "riscv64"}: "", {"openbsd", "amd64"}: "",
	} {
		if got := cliAsset(in[0], in[1]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// The root hook reads what the sandboxed agent staged: a symlink to a secret is refused without its content
// reaching the error (which goes to the journal).
func TestVerifyRefusesSymlinks(t *testing.T) {
	newRelease(t, "0.3.1", []byte("#!/bin/sh\necho exitdial 0.3.1\n"))
	dir := t.TempDir()
	if err := Stage(context.Background(), dir, "0.3.1"); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "token")
	os.WriteFile(secret, []byte("ed_secret_token_value\n"), 0o600)
	v := filepath.Join(dir, Dir, "version")
	os.Remove(v)
	if err := os.Symlink(secret, v); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	_, err := Verify(dir)
	if err == nil || strings.Contains(err.Error(), "ed_secret") {
		t.Fatalf("symlinked version: %v", err)
	}
	// a plain file with a non-release version: refused, content not echoed
	os.Remove(v)
	os.WriteFile(v, []byte("ed_secret_token_value\n"), 0o600)
	if _, err := Verify(dir); err == nil || strings.Contains(err.Error(), "ed_secret") {
		t.Fatalf("odd version: %v", err)
	}
}
