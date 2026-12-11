package check

import (
	"net/http"
	"net/http/httptest"
)

// handlerTransport serves requests in-process from an http.Handler, so tests
// can point a Client at an httptest-style fixture server without TLS or DNS.
// The handler sees the original Host and URL, so one handler can emulate
// several hostnames.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	// Handlers expect a server-side request.
	r2 := r.Clone(r.Context())
	r2.RequestURI = r.URL.RequestURI()
	r2.Host = r.URL.Host
	t.h.ServeHTTP(rec, r2)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

// NewTestClient returns a Client whose requests are answered by h.
func NewTestClient(h http.Handler, ipCountry string) *Client {
	return NewClient(ClientOptions{Transport: handlerTransport{h}, IPCountry: ipCountry})
}

// NewHandlerTransport answers requests in-process from h (tests of other packages).
func NewHandlerTransport(h http.Handler) http.RoundTripper { return handlerTransport{h} }
