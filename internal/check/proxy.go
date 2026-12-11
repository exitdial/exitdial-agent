package check

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// exitProxy is the proxy every request of this process goes through when set (--proxy): the exit being measured.
// The checks, the address lookup and the uploads all leave through it, so the service sees the exit's address and
// accepts the run for it. Set once at start-up, before any request.
var exitProxy *url.URL

// SetExitProxy sets the exit proxy (nil: none).
func SetExitProxy(u *url.URL) { exitProxy = u }

// ExitProxy is the exit proxy, or nil.
func ExitProxy() *url.URL { return exitProxy }

// ProxyFunc is every transport's proxy rule: the exit proxy when set, otherwise the environment's.
func ProxyFunc(r *http.Request) (*url.URL, error) {
	if exitProxy != nil {
		return exitProxy, nil
	}
	return http.ProxyFromEnvironment(r)
}

// ParseExitProxy reads --proxy: socks5://, socks5h:// (names resolved by the exit), http:// or https://, with an
// optional user:password and a port, nothing else.
func ParseExitProxy(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("not a proxy URL; use socks5://host:port, socks5h://, http:// or https://, with user:password@ if the proxy needs it")
	}
	switch u.Scheme {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, errors.New("proxy scheme " + u.Scheme + " is not supported; use socks5, socks5h, http or https")
	}
	if u.Port() == "" {
		return nil, errors.New("the proxy URL needs a port, e.g. socks5://10.0.0.5:1080")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the proxy URL takes no path, query or fragment")
	}
	u.Path = ""
	return u, nil
}

// ProxyDisplay names a proxy for logs: scheme and host, never the user or password.
func ProxyDisplay(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
