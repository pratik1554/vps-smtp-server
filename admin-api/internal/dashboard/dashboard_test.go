package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesIndexAndAssetsWithSecurityHeaders(t *testing.T) {
	h := Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("index content-type = %q", ct)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "connect-src 'self'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP %q is missing %q", csp, directive)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP allows unsafe sources: %q", csp)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q", got)
	}
	index := rec.Body.String()
	for _, want := range []string{`id="login-form"`, `/assets/dashboard.js`, `/assets/dashboard.css`, `id="app"`, `id="content"`} {
		if !strings.Contains(index, want) {
			t.Errorf("index is missing %q", want)
		}
	}
	for _, forbidden := range []string{"<script>", "onclick=", "style="} {
		if strings.Contains(index, forbidden) {
			t.Errorf("index contains inline markup %q, incompatible with CSP", forbidden)
		}
	}

	for name, ctype := range map[string]string{
		"dashboard.css": "text/css",
		"dashboard.js":  "text/javascript",
		"favicon.svg":   "image/svg+xml",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/"+name, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /assets/%s = %d", name, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, ctype) {
			t.Errorf("%s content-type = %q, want %s", name, ct, ctype)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("%s is empty", name)
		}
	}

	for _, path := range []string{"/assets/../dashboard.go", "/assets/unknown", "/assets/index.html", "/other"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("GET %s = 200, want an error or redirect", path)
		}
	}
	if _, err := assets.ReadFile("static/index.html"); err != nil {
		t.Errorf("embedded index missing: %v", err)
	}
}
