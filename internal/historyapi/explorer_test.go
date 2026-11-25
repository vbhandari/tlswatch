package historyapi

import (
	"net/http"
	"testing"
)

func TestExplorerHostMethodAndSecurityHeaders(t *testing.T) {
	handler, _ := testHandler(t)
	for _, path := range []string{"/explorer", "/explorer/", "/explorer.js", "/explorer.css"} {
		good := request(handler, http.MethodGet, path, "127.0.0.1:8080")
		if good.Code != http.StatusOK || good.Header().Get("Content-Security-Policy") == "" ||
			good.Header().Get("X-Content-Type-Options") != "nosniff" || good.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d headers=%v", path, good.Code, good.Header())
		}
		if got := request(handler, http.MethodGet, path, "evil.example:8080").Code; got != http.StatusMisdirectedRequest {
			t.Fatalf("%s wrong host: %d", path, got)
		}
		if got := request(handler, http.MethodPost, path, "127.0.0.1:8080").Code; got != http.StatusMethodNotAllowed {
			t.Fatalf("%s POST: %d", path, got)
		}
	}
}
