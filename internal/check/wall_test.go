package check

import (
	"net/http"
	"testing"
)

func resp(status int, hdr map[string]string, body string) *Response {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &Response{Status: status, Header: h, Body: []byte(body)}
}

// The pages below are cut from answers seen while the 0.4.2 catalogue was written (bet365 and Truth Social from
// Globalping probes, BetMGM from a residential line), with the addresses taken out.
func TestWallCloudflareBlock(t *testing.T) {
	cf := map[string]string{"Server": "cloudflare", "Cf-Ray": "a68463f27ba7c417-WAW"}
	cases := []struct {
		name string
		r    *Response
		want string
	}{
		{"WAF block template", resp(403, cf, `<!DOCTYPE html><head><title>Attention Required! | Cloudflare</title></head>
<body><div class="cf-wrapper"><h1 data-translate="block_headline">Sorry, you have been blocked</h1>
<h2 class="cf-subheadline">You are unable to access bet365.com</h2></div></body>`), "Cloudflare block"},
		{"error 1020", resp(403, map[string]string{"Server": "cloudflare"}, `<title>Access denied | www.example.com used Cloudflare to restrict access</title>
<span class="cf-error-code">1020</span> error code: 1020`), "Cloudflare block"},
		{"site's custom block page printing this Ray ID", resp(403, cf, `<!DOCTYPE html><html><head><title>betmgm.com</title></head>
<body><div class="ray">a68463f27ba7c417</div>&copy; BetMGM</body></html>`), "Cloudflare block"},
		{"a 403 of the site's own on Cloudflare", resp(403, cf, `{"error":"forbidden","message":"Your region is not supported"}`), ""},
		{"a Ray ID that is not this response's", resp(403, cf, `<p>ray 0123456789abcdef</p>`), ""},
		{"Ray ID text without Cloudflare serving it", resp(403, map[string]string{"Server": "nginx", "Cf-Ray": "a68463f27ba7c417-WAW"}, `a68463f27ba7c417`), ""},
		{"the block template on a 200 is the site's own page", resp(200, cf, `<title>Attention Required! | Cloudflare</title> Sorry, you have been blocked`), ""},
		{"the challenge stays a challenge", resp(403, cf, `<html><head><title>Just a moment...</title></head><body>a68463f27ba7c417</body></html>`), "Cloudflare challenge"},
	}
	for _, c := range cases {
		if got := Wall(c.r); got != c.want {
			t.Errorf("%s: Wall = %q, want %q", c.name, got, c.want)
		}
	}
	if IsChallengeWall("Cloudflare block") || IsChallengeWall("Akamai access denied") || !IsChallengeWall("Cloudflare challenge") {
		t.Error("a Cloudflare block and an Akamai denial are hard walls; a Cloudflare challenge is not")
	}
}
