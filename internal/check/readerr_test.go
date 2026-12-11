package check

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type cutTransport struct{ status int }

type failAfter struct{ r io.Reader }

func (f failAfter) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err == io.EOF {
		return n, errors.New("connection reset by peer")
	}
	return n, err
}

func (t cutTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: t.status, Header: http.Header{}, Body: io.NopCloser(failAfter{strings.NewReader("<html><title>ok</title>")}), Request: r}, nil
}

// A 2xx body cut off by a read error must fail, not be judged on the part that arrived.
func TestReadErrorOn2xxIsAnError(t *testing.T) {
	c := NewClient(ClientOptions{Transport: cutTransport{200}})
	if _, err := c.Do(context.Background(), Req{URL: "https://example.test/"}); err == nil || !strings.Contains(err.Error(), "reading the answer failed") {
		t.Fatalf("err = %v", err)
	}
	c = NewClient(ClientOptions{Transport: cutTransport{403}})
	r, err := c.Do(context.Background(), Req{URL: "https://example.test/"})
	if err != nil || r.Status != 403 || !strings.Contains(string(r.Body), "title") {
		t.Fatalf("non-2xx keeps what arrived: %v %v", r, err)
	}
}

// readCapped never returns more than max bytes, even when a read would deliver more.
func TestReadCappedExact(t *testing.T) {
	src := bytes.NewReader(bytes.Repeat([]byte("x"), 100_000))
	b, trunc, err := readCapped(src, 40_000, "", 0)
	if err != nil || !trunc || len(b) != 40_000 {
		t.Fatalf("len %d trunc %v err %v", len(b), trunc, err)
	}
	b, trunc, _ = readCapped(bytes.NewReader([]byte("short")), 40_000, "", 0)
	if trunc || string(b) != "short" {
		t.Fatalf("short body: %q %v", b, trunc)
	}
}
