package historyapi

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed explorer.html explorer.js explorer.css
var explorerFiles embed.FS

func serveExplorer(w http.ResponseWriter, r *http.Request) {
	name, contentType := "explorer.html", "text/html; charset=utf-8"
	if r.URL.Path == "/explorer.js" {
		name, contentType = "explorer.js", "text/javascript; charset=utf-8"
	} else if r.URL.Path == "/explorer.css" {
		name, contentType = "explorer.css", "text/css; charset=utf-8"
	}
	data, err := explorerFiles.ReadFile(name)
	if err != nil {
		http.Error(w, "explorer unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", strings.Join([]string{
		"default-src 'none'", "script-src 'self'", "style-src 'self'",
		"connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'",
	}, "; "))
	_, _ = w.Write(data)
}
