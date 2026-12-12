package application

import (
	_ "embed"
	"html/template"
	"net/http"
)

//go:embed privacy.html
var privacyHTML string

var policy = template.Must(template.New("privacy").Parse(privacyHTML))

func privacyPolicy(w http.ResponseWriter, r *http.Request) {
	lang := "ru"
	if r.URL.Path == "/privacy/en" {
		lang = "en"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	w.Header().Set("Cache-Control", "public, max-age=300, no-transform")
	if r.Method == http.MethodHead {
		return
	}
	_ = policy.Execute(w, lang)
}
