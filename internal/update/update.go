// Package update fetches, verifies and stages a signed release of the binary for the agent's optional self-update,
// and verifies a staged release again for the installer unit's root hook, which installs it.
//
// A release is what install.sh downloads: <Base>/<version>/{<name>-linux-<arch>, checksums.txt, checksums.txt.sig},
// where checksums.txt.sig is a raw Ed25519 signature over checksums.txt (openssl pkeyutl -rawin) by the release
// key, and checksums.txt lists the SHA-256 of every asset (sha256sum format). Nothing is staged or installed
// without that signature: a build without the release key refuses every update.
package update

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
)

// ReleaseKey is the release-signing public key, base64 of its SubjectPublicKeyInfo (the body of the PEM, the
// same value as install.sh's RELEASE_PUBKEY). Empty until the owner generates it: such a build updates nothing.
// ReleaseKeyBackup is a second, offline key (install.sh's RELEASE_PUBKEY_BACKUP): a release signed by either is
// accepted, so the primary can be retired without stranding agents (README «Keys and signatures»).
var (
	ReleaseKey       = "MCowBQYDK2VwAyEAAKQ9x+SCdyFFrE203Rz2FrZd8r59hJ+MJwazO9F5Qrk="
	ReleaseKeyBackup = "MCowBQYDK2VwAyEAamtLv5ZvzCfn/7kIuKCApVZbBGI+IVzTO0Q96PItWnQ="
)

// Base is where releases are downloaded from (install.sh's default, without the version).
var Base = brand.Homepage + "/dl"

// Dir is the staging directory's name inside the agent's state directory.
const Dir = "update"

const (
	maxSums   = 64 << 10
	maxSig    = 1 << 10
	maxBinary = 96 << 20
)

var (
	ErrNoKey  = errors.New("this build has no release key, so it cannot verify an update")
	versionRe = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(-[0-9A-Za-z.-]{1,40})?$`)
	releaseRe = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`)
	testKey   ed25519.PublicKey
	// httpClient's timeout is a backstop for a stalled server: callers pass their own, shorter deadlines.
	httpClient = &http.Client{Timeout: 15 * time.Minute}
)

// UserAgent is sent with every request; the CLI sets it to its own (api.Client.UserAgent), so the site can tell an
// update check or an agent's self-update apart from a person downloading a release.
var UserAgent = brand.Name

// TestKey trusts a key instead of ReleaseKey (tests only).
func TestKey(k ed25519.PublicKey) { testKey = k }

// key returns the primary release key (or the test key).
func key() (ed25519.PublicKey, error) {
	ks, err := keys()
	if err != nil {
		return nil, err
	}
	return ks[0], nil
}

// keys returns the trusted release keys: the primary, then the backup when set.
func keys() ([]ed25519.PublicKey, error) {
	if testKey != nil {
		return []ed25519.PublicKey{testKey}, nil
	}
	if ReleaseKey == "" {
		return nil, ErrNoKey
	}
	var out []ed25519.PublicKey
	for _, s := range []string{ReleaseKey, ReleaseKeyBackup} {
		if s == "" {
			continue
		}
		k, err := parseKey(s)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func parseKey(s string) (ed25519.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the release key is not Ed25519")
	}
	return ek, nil
}

// Asset is this platform's release binary name, or "" where the agent does not update itself (only Linux).
// A variable for tests.
var Asset = asset

func asset() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	arch := runtime.GOARCH
	switch arch {
	case "amd64", "arm64":
	case "arm":
		arch = "armv7"
	default:
		return ""
	}
	return brand.Name + "-linux-" + arch
}

// CLIAsset is this platform's release binary name for `exitdial update`, or "" where no build is published (the
// platforms of scripts/build.sh).
func CLIAsset() string { return cliAsset(runtime.GOOS, runtime.GOARCH) }

func cliAsset(goos, arch string) string {
	if arch == "arm" {
		arch = "armv7"
	}
	switch goos + "/" + arch {
	case "linux/amd64", "linux/arm64", "linux/armv7", "darwin/amd64", "darwin/arm64", "freebsd/amd64":
		return brand.Name + "-" + goos + "-" + arch
	case "windows/amd64":
		return brand.Name + "-windows-amd64.exe"
	}
	return ""
}

// Latest returns the newest release version from <Base>/latest/VERSION. The file is not signed: use it to tell
// that an update exists, and Download (which checks the signature) to get it.
func Latest(ctx context.Context) (string, error) {
	p, err := Probe(ctx)
	return p.Latest, err
}

// ProbeResult is what one lookup of the newest release also tells: the server's clock and how long it took.
type ProbeResult struct {
	Latest string
	// ServerTime is the answer's Date header (zero when it has none); Took is the time from request to answer.
	ServerTime time.Time
	Took       time.Duration
}

// Probe is Latest with the server's clock and the round trip, for `doctor`: one request to <Base>/latest/VERSION.
// ServerTime and Took are filled in whenever the server answered, even when Latest is not a version.
func Probe(ctx context.Context) (ProbeResult, error) {
	var r ProbeResult
	if err := checkBase(Base); err != nil {
		return r, err
	}
	var b bytes.Buffer
	start := time.Now()
	h, err := fetch(ctx, strings.TrimRight(Base, "/")+"/latest/VERSION", 64, &b)
	if h != nil {
		r.Took = time.Since(start)
		r.ServerTime, _ = http.ParseTime(h.Get("Date"))
	}
	if err != nil {
		return r, err
	}
	v := strings.TrimSpace(b.String())
	if !releaseRe.MatchString(v) {
		return r, errors.New("the release server answered with something that is not a version")
	}
	r.Latest = v
	return r, nil
}

// Newer reports whether release version latest is newer than current (X.Y.Z; a pre-release such as 0.3.0-dev is
// older than 0.3.0). latest must be a plain release version.
func Newer(latest, current string) bool {
	if !releaseRe.MatchString(latest) {
		return false
	}
	l, c := parse(latest), parse(strings.TrimPrefix(current, "v"))
	if c == nil {
		return false
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return c[3] == 1 // same X.Y.Z: newer only than a pre-release
}

func parse(v string) []int {
	m := versionRe.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	out := make([]int, 4)
	for i := 0; i < 3; i++ {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	if m[4] != "" {
		out[3] = 1
	}
	return out
}

// verify checks the signature over sums and returns the SHA-256 listed for asset.
func verify(sums, sig []byte, asset string) ([]byte, error) {
	ks, err := keys()
	if err != nil {
		return nil, err
	}
	ok := false
	for _, k := range ks {
		ok = ok || (len(sig) == ed25519.SignatureSize && ed25519.Verify(k, sums, sig))
	}
	if !ok {
		return nil, errors.New("checksums.txt is not signed by the release key")
	}
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			h, err := hex.DecodeString(f[0])
			if err != nil || len(h) != sha256.Size {
				return nil, errors.New("checksums.txt has a malformed line for " + asset)
			}
			return h, nil
		}
	}
	return nil, errors.New("checksums.txt does not list " + asset)
}

func get(ctx context.Context, u string, limit int64, w io.Writer) error {
	_, err := fetch(ctx, u, limit, w)
	return err
}

// fetch is get that also returns the answer's headers.
func fetch(ctx context.Context, u string, limit int64, w io.Writer) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.Header, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp.Header, err
	}
	if n > limit {
		return resp.Header, fmt.Errorf("%s: larger than %d bytes", u, limit)
	}
	return resp.Header, nil
}

func checkBase(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if h := u.Hostname(); u.Scheme == "http" && (h == "127.0.0.1" || h == "::1" || h == "localhost") {
		return nil
	}
	return errors.New("updates are downloaded over https only")
}

// signed downloads a release's checksums.txt and its signature and returns them with the SHA-256 listed for asset.
func signed(ctx context.Context, version, asset string) (sums, sig, want []byte, err error) {
	if !releaseRe.MatchString(version) {
		return nil, nil, nil, fmt.Errorf("not a release version: %q", version)
	}
	if _, err := key(); err != nil {
		return nil, nil, nil, err
	}
	if err := checkBase(Base); err != nil {
		return nil, nil, nil, err
	}
	var bs, bg bytes.Buffer
	if err := get(ctx, releaseURL(version)+"checksums.txt", maxSums, &bs); err != nil {
		return nil, nil, nil, err
	}
	if err := get(ctx, releaseURL(version)+"checksums.txt.sig", maxSig, &bg); err != nil {
		return nil, nil, nil, err
	}
	want, err = verify(bs.Bytes(), bg.Bytes(), asset)
	return bs.Bytes(), bg.Bytes(), want, err
}

func releaseURL(version string) string { return strings.TrimRight(Base, "/") + "/" + version + "/" }

// binary downloads asset of a release into w and checks it against want.
func binary(ctx context.Context, version, asset string, want []byte, w io.Writer) error {
	h := sha256.New()
	if err := get(ctx, releaseURL(version)+asset, maxBinary, io.MultiWriter(w, h)); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return errors.New("the downloaded binary does not match its SHA-256 in checksums.txt")
	}
	return nil
}

// Download writes asset of release version to w, after checking the signature over checksums.txt and the asset's
// SHA-256 in it. When it fails, what was written to w must be thrown away.
func Download(ctx context.Context, version, asset string, w io.Writer) error {
	_, _, want, err := signed(ctx, version, asset)
	if err != nil {
		return err
	}
	return binary(ctx, version, asset, want, w)
}

// Stage downloads release version into <stateDir>/update after verifying the signature and the binary's SHA-256.
// What it leaves there is verified again by Verify before anything is installed.
func Stage(ctx context.Context, stateDir, version string) error {
	asset := Asset()
	if asset == "" {
		return errors.New("self-update is for Linux only")
	}
	sums, sig, want, err := signed(ctx, version, asset)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(stateDir, ".update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f, err := os.OpenFile(filepath.Join(tmp, brand.Name), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	err = binary(ctx, version, asset, want, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for name, b := range map[string][]byte{"checksums.txt": sums, "checksums.txt.sig": sig, "version": []byte(version + "\n")} {
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o600); err != nil {
			return err
		}
	}
	dst := filepath.Join(stateDir, Dir)
	os.RemoveAll(dst)
	return os.Rename(tmp, dst)
}

// Staged is a staged release that passed Verify.
type Staged struct {
	Version string
	Binary  []byte
}

// Verify reads a staged release (written by the less trusted agent) and checks it again: the signature over its
// checksums.txt with this binary's own release key, and the binary's SHA-256. The binary is returned in memory, so
// what is installed is exactly what was hashed.
func Verify(stateDir string) (*Staged, error) {
	asset := Asset()
	if asset == "" {
		return nil, errors.New("self-update is for Linux only")
	}
	dir := filepath.Join(stateDir, Dir)
	// The staged files are written by the sandboxed agent and read by the root hook: a symlink (to a secret such as
	// the token) or a FIFO (which would block the hook) is refused before it is opened, the file opened must be
	// the one checked, and nothing read from a refused file goes into an error message.
	read := func(name string, limit int64) ([]byte, error) {
		p := filepath.Join(dir, name)
		li, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("%s: missing", name)
		}
		if !li.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		f, err := os.OpenFile(p, os.O_RDONLY|openNoFollow, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: cannot be opened", name)
		}
		defer f.Close()
		if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		var b bytes.Buffer
		if n, err := io.Copy(&b, io.LimitReader(f, limit+1)); err != nil || n > limit {
			return nil, fmt.Errorf("%s: unreadable or too large", name)
		}
		return b.Bytes(), nil
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return nil, errors.New("no staged update")
	}
	v, err := read("version", 64)
	if err != nil {
		return nil, err
	}
	version := strings.TrimSpace(string(v))
	if !releaseRe.MatchString(version) {
		return nil, errors.New("the staged version is not a release version")
	}
	sums, err := read("checksums.txt", maxSums)
	if err != nil {
		return nil, err
	}
	sig, err := read("checksums.txt.sig", maxSig)
	if err != nil {
		return nil, err
	}
	want, err := verify(sums, sig, asset)
	if err != nil {
		return nil, err
	}
	bin, err := read(brand.Name, maxBinary)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(bin); !bytes.Equal(got[:], want) {
		return nil, errors.New("the staged binary does not match its signed SHA-256")
	}
	// the version is not covered by the signature: the binary itself must report it (checked by the hook, which
	// runs it), and it must be listed in the signed checksums under its asset name, as checked above.
	return &Staged{Version: version, Binary: bin}, nil
}

// Clear removes a staged release.
func Clear(stateDir string) { os.RemoveAll(filepath.Join(stateDir, Dir)) }
