package application

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrivacyPage(t *testing.T) {
	handler := newTestServer(Dependencies{}).Handler()
	for _, tc := range []struct{ path, lang, title string }{
		{"/privacy", "ru", "Политика конфиденциальности"},
		{"/privacy/en", "en", "Privacy policy"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Content-Language") != tc.lang {
				t.Fatalf("unexpected response %d %v", w.Code, w.Header())
			}
			for _, text := range []string{tc.title, "Dive", "mailto:contact@godive.dev", "GIPHY", "APNs", "Android", "iOS", "</html>"} {
				if !strings.Contains(w.Body.String(), text) {
					t.Errorf("missing %q", text)
				}
			}
			if !strings.Contains(w.Header().Get("Cache-Control"), "no-transform") || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "<script") {
				t.Error("policy must work without scripts or cookies")
			}
			head := httptest.NewRecorder()
			handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, tc.path, nil))
			if head.Code != http.StatusOK || head.Body.Len() != 0 {
				t.Fatalf("unexpected HEAD response %d", head.Code)
			}
		})
	}
}

func TestPrivacyRouting(t *testing.T) {
	handler := newTestServer(Dependencies{}).Handler()
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/", http.StatusFound},
		{"GET", "/healthz", http.StatusOK},
		{"GET", "/unknown", http.StatusNotFound},
		{"POST", "/privacy", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code || (tc.path == "/" && w.Header().Get("Location") != "/privacy") {
			t.Errorf("%s %s returned %d and %v", tc.method, tc.path, w.Code, w.Header())
		}
	}
}
