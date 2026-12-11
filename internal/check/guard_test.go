package check

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestInternalAddr(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"fe80::1", "fd00::1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "224.0.0.1"} {
		if !InternalAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s: not internal", s)
		}
	}
	// public, fake-IP DNS and carrier-grade NAT stay reachable
	for _, s := range []string{"8.8.8.8", "2606:4700::1", "198.18.0.5", "100.64.1.1"} {
		if InternalAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s: internal", s)
		}
	}
	if err := InternalDialGuard("tcp", "169.254.169.254:80", nil); !errors.Is(err, ErrInternalTarget) {
		t.Errorf("dial guard: %v", err)
	}
	if err := InternalDialGuard("tcp", "[2606:4700::1]:443", nil); err != nil {
		t.Errorf("dial guard on a public address: %v", err)
	}
}

func TestBuiltinRedirect(t *testing.T) {
	req := func(s string) *http.Request { u, _ := url.Parse(s); return &http.Request{URL: u} }
	cases := map[string]error{
		"https://www.example.com/x":   nil,
		"https://8.8.8.8/":            nil,
		"http://www.example.com/":     http.ErrUseLastResponse,
		"https://localhost/":          ErrInternalTarget,
		"https://api.localhost/":      ErrInternalTarget,
		"https://intranet/":           ErrInternalTarget,
		"https://127.0.0.1:8080/":     ErrInternalTarget,
		"https://[::1]/":              ErrInternalTarget,
		"https://169.254.169.254/x":   ErrInternalTarget,
		"https://[fd00::5]/":          ErrInternalTarget,
		"https://metadata.internal./": nil, // a name: the dial guard decides after DNS
	}
	for in, want := range cases {
		if got := BuiltinRedirect(req(in)); !errors.Is(got, want) && got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

func TestParseExitProxy(t *testing.T) {
	for _, s := range []string{"socks5://203.0.113.5:1080", "socks5h://u:p@exit.example.net:1080", "http://10.0.0.5:3128", "https://p.example.net:443/"} {
		u, err := ParseExitProxy(s)
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		if d := ProxyDisplay(u); strings.Contains(d, "@") || strings.Contains(d, ":p") && strings.Contains(s, "u:p@") {
			t.Errorf("%s: display %q shows the credentials", s, d)
		}
	}
	for _, s := range []string{"", "203.0.113.5:1080", "ftp://h:21", "socks5://h", "socks5://h:1080/x", "socks5://h:1080?a=1", "socks4://h:1080"} {
		if _, err := ParseExitProxy(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	u, _ := ParseExitProxy("socks5h://u:p@exit.example.net:1080")
	SetExitProxy(u)
	defer SetExitProxy(nil)
	r, _ := http.NewRequest("GET", "https://www.netflix.com/", nil)
	if p, _ := ProxyFunc(r); p != u || !ProxyConfigured() {
		t.Errorf("ProxyFunc: %v", p)
	}
}
