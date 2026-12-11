package check

import (
	"html"
	"net/http"
	"strings"
)

// Wall names a generic CDN or WAF wall the response shows (vendor-level, not
// service-specific), or "" if none.
func Wall(r *Response) string {
	h := r.Header
	switch {
	case strings.EqualFold(h.Get("Cf-Mitigated"), "challenge"):
		return "Cloudflare challenge"
	case r.Status == 403 || r.Status == 503 || r.Status == 429:
		body := r.Body
		if len(body) < 8<<10 {
			body = []byte(html.UnescapeString(string(body))) // Akamai encodes its error page
		}
		low := strings.ToLower(string(body))
		if strings.Contains(low, "<title>just a moment") || strings.Contains(low, "cf-browser-verification") ||
			strings.Contains(low, "/cdn-cgi/challenge-platform/h/") && strings.Contains(low, "challenge") {
			return "Cloudflare challenge"
		}
		if r.Status == 403 && cloudflareBlock(h, low) {
			return "Cloudflare block"
		}
		if strings.Contains(low, "errors.edgesuite.net") && strings.Contains(low, "access denied") {
			return "Akamai access denied"
		}
		if strings.Contains(low, "captcha-delivery.com") || h.Get("X-Datadome") != "" {
			return "DataDome captcha"
		}
		if strings.Contains(low, "px-captcha") {
			return "PerimeterX captcha"
		}
	}
	if a := strings.ToLower(h.Get("X-Amzn-Waf-Action")); a == "challenge" || a == "captcha" {
		return "AWS WAF " + a
	}
	if r.URL != nil && strings.Contains(r.URL.Path, "/sorry/") && strings.Contains(r.URL.Host, "google.") {
		return "Google unusual-traffic page"
	}
	return ""
}

// cloudflareBlock tells Cloudflare's own block pages (a WAF rule, error 1020 «Access denied», 1010, or a
// site's custom block page) from the site's answer: Cloudflare's template, or a 403 from Cloudflare whose page
// prints the Ray ID of this very response, which only Cloudflare's error pages do. low is the lower-cased body.
func cloudflareBlock(h http.Header, low string) bool {
	if strings.Contains(low, "used cloudflare to restrict access") || strings.Contains(low, "error code: 1020") ||
		strings.Contains(low, "<title>attention required! | cloudflare</title>") && strings.Contains(low, "you have been blocked") {
		return true
	}
	if !strings.EqualFold(h.Get("Server"), "cloudflare") {
		return false
	}
	ray, _, _ := strings.Cut(strings.ToLower(h.Get("Cf-Ray")), "-")
	return len(ray) >= 12 && strings.Contains(low, ray)
}

// hardWalls are walls that refuse the address outright. Every other wall is a
// challenge or captcha that a real browser may pass, so it is only a signal.
var hardWalls = map[string]bool{"Akamai access denied": true, "Cloudflare block": true}

// IsChallengeWall reports whether wall w is a challenge rather than a hard block.
func IsChallengeWall(w string) bool { return w != "" && !hardWalls[w] }
