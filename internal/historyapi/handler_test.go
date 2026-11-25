package historyapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
	"go.yaml.in/yaml/v3"
)

func testHandler(t *testing.T) (http.Handler, *history.Store) {
	t.Helper()
	store, err := history.Open(filepath.Join(t.TempDir(), "api-history.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close history store: %v", err)
		}
	})
	for i := 1; i <= 3; i++ {
		at := time.Date(2026, 11, 22, 12, i, 0, 0, time.UTC)
		result := report.Result{
			Endpoint: "api",
			Decision: policy.Pass,
			Findings: []policy.Finding{{Rule: "server_verified", Status: policy.Pass}},
			Observation: probe.Observation{
				Endpoint:   "api",
				Address:    "api.example:443",
				ServerName: "api.example",
				StartedAt:  at,
				TLS: &probe.TLSState{
					Version: "1.3",
					VerifiedChain: []probe.Certificate{
						{Subject: "CN=api.example", SHA256: fmt.Sprintf("%064x", i)},
					},
				},
			},
		}
		run := report.New("profiles/api.yaml", at, []report.Result{result})
		if err := store.Record(&run); err != nil {
			t.Fatal(err)
		}
	}
	handler, err := NewHandler(store, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	return handler, store
}

func request(handler http.Handler, method, target, host string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestHistoryReturnsLifecycleEvidence(t *testing.T) {
	handler, store := testHandler(t)
	at := time.Now().UTC().Truncate(time.Second)
	next := at.Add(time.Hour)
	run := report.New("profile.yaml", at, []report.Result{{
		Endpoint: "lifecycle", Decision: policy.Pass,
		Observation: probe.Observation{Endpoint: "lifecycle", StartedAt: at,
			TLS: &probe.TLSState{Version: "1.3", Lifecycle: &probe.Lifecycle{
				MustStaple: true, SCTTimestamps: []time.Time{at},
				Staple: probe.RevocationEvidence{Source: "staple", Presented: true, Valid: true, Status: "good", ThisUpdate: &at, NextUpdate: &next},
			}}},
	}})
	if err := store.Record(&run); err != nil {
		t.Fatal(err)
	}
	response := request(handler, http.MethodGet, pathHistory+"?endpoint=lifecycle", "127.0.0.1:8080")
	if response.Code != http.StatusOK {
		t.Fatalf("history status %d: %s", response.Code, response.Body)
	}
	var decoded historyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Items) != 1 || decoded.Items[0].Observation.TLS.Lifecycle == nil ||
		!decoded.Items[0].Observation.TLS.Lifecycle.MustStaple || decoded.Items[0].Observation.TLS.Lifecycle.Staple.Status != "good" ||
		len(decoded.Items[0].Observation.TLS.Lifecycle.SCTTimestamps) != 1 {
		t.Fatalf("lifecycle history = %+v", decoded.Items)
	}
}

func TestHistoryReturnsReplicaObservationsAndDrift(t *testing.T) {
	handler, store := testHandler(t)
	at := time.Now().UTC().Truncate(time.Second)
	run := report.New("profile.yaml", at, []report.Result{{
		Endpoint: "replicas", Decision: policy.Fail,
		Findings: []policy.Finding{{Rule: policy.RuleReplicaConsistency, Status: policy.Fail}},
		Observation: probe.Observation{Endpoint: "replicas", Address: "replicas.example:443",
			ServerName: "replicas.example", StartedAt: at,
			ResolvedAddresses: []string{"127.0.0.1:443"},
			Replicas: []probe.ReplicaObservation{{Address: "127.0.0.1:443", TLS: &probe.TLSState{
				Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf"}},
			}}},
		},
		Drift: &report.Drift{ComparedWith: at.Add(-time.Minute), Changes: []report.DriftChange{},
			Replicas: []report.ReplicaDrift{{Address: "127.0.0.1:443", Changes: []report.DriftChange{
				{Field: report.DriftLeafCertificate, Previous: "old", Current: "leaf"},
			}}}},
	}})
	if err := store.Record(&run); err != nil {
		t.Fatal(err)
	}
	response := request(handler, http.MethodGet, pathHistory+"?endpoint=replicas", "127.0.0.1:8080")
	if response.Code != http.StatusOK {
		t.Fatalf("history status %d: %s", response.Code, response.Body)
	}
	var decoded historyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Items) != 1 || len(decoded.Items[0].Observation.Replicas) != 1 ||
		decoded.Items[0].Observation.ResolvedAddresses[0] != "127.0.0.1:443" ||
		decoded.Items[0].Drift == nil || len(decoded.Items[0].Drift.Replicas) != 1 {
		t.Fatalf("replica history = %+v", decoded.Items)
	}
}

func TestHistoryEndpointReturnsFilterableCursorPages(t *testing.T) {
	handler, _ := testHandler(t)
	filter := url.Values{
		"endpoint":    {"api"},
		"address":     {"api.example:443"},
		"server_name": {"api.example"},
		"limit":       {"2"},
	}
	target := pathHistory + "?" + filter.Encode()
	first := request(handler, http.MethodGet, target, "127.0.0.1:8080")
	if first.Code != http.StatusOK || first.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("first response: status=%d headers=%v body=%s", first.Code, first.Header(), first.Body)
	}
	if first.Header().Get("Cache-Control") != "no-store" || first.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("safety headers = %v", first.Header())
	}
	var response historyResponse
	if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.APIVersion != apiVersion || response.Page.Limit != 2 || response.Page.NextCursor == "" ||
		len(response.Items) != 2 {
		t.Fatalf("first page = %+v", response)
	}
	if response.Items[0].RunID != 3 || response.Items[1].RunID != 2 ||
		response.Items[0].Endpoint.Address != "api.example:443" ||
		response.Items[0].Endpoint.ServerName != "api.example" {
		t.Errorf("first page items = %+v", response.Items)
	}
	if strings.Contains(first.Body.String(), "profiles/api.yaml") {
		t.Errorf("history response exposed a local profile path: %s", first.Body)
	}

	filter.Set("cursor", response.Page.NextCursor)
	second := request(handler, http.MethodGet, pathHistory+"?"+filter.Encode(), "localhost:8080")
	if second.Code != http.StatusOK {
		t.Fatalf("second response: status=%d body=%s", second.Code, second.Body)
	}
	var secondResponse historyResponse
	if err := json.Unmarshal(second.Body.Bytes(), &secondResponse); err != nil {
		t.Fatal(err)
	}
	if len(secondResponse.Items) != 1 || secondResponse.Items[0].RunID != 1 || secondResponse.Page.NextCursor != "" {
		t.Errorf("second page = %+v", secondResponse)
	}
}

func TestHealthAndProblemResponses(t *testing.T) {
	handler, _ := testHandler(t)
	health := request(handler, http.MethodGet, pathHealth, "127.0.0.1:8080")
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), `"status":"ok"`) {
		t.Fatalf("health response: status=%d body=%s", health.Code, health.Body)
	}
	if strings.Contains(health.Body.String(), "api-history.db") {
		t.Errorf("health response leaked database details: %s", health.Body)
	}

	tests := []struct {
		name, method, target, host string
		status                     int
	}{
		{"unknown route", http.MethodGet, "/api/v1/other", "127.0.0.1:8080", http.StatusNotFound},
		{"write method", http.MethodPost, pathHistory, "127.0.0.1:8080", http.StatusMethodNotAllowed},
		{"unknown query", http.MethodGet, pathHistory + "?admin=true", "127.0.0.1:8080", http.StatusBadRequest},
		{"duplicate query", http.MethodGet, pathHistory + "?limit=1&limit=2", "127.0.0.1:8080", http.StatusBadRequest},
		{"empty limit", http.MethodGet, pathHistory + "?limit=", "127.0.0.1:8080", http.StatusBadRequest},
		{"empty filter", http.MethodGet, pathHistory + "?endpoint=", "127.0.0.1:8080", http.StatusBadRequest},
		{"too many results", http.MethodGet, pathHistory + "?limit=1001", "127.0.0.1:8080", http.StatusBadRequest},
		{"invalid cursor", http.MethodGet, pathHistory + "?cursor=bad", "127.0.0.1:8080", http.StatusBadRequest},
		{"wrong host", http.MethodGet, pathHistory, "attacker.example:8080", http.StatusMisdirectedRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := request(handler, tt.method, tt.target, tt.host)
			if response.Code != tt.status || response.Header().Get("Content-Type") != "application/problem+json; charset=utf-8" {
				t.Fatalf("response: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body)
			}
			if tt.status == http.StatusMethodNotAllowed && response.Header().Get("Allow") != http.MethodGet {
				t.Errorf("Allow = %q", response.Header().Get("Allow"))
			}
		})
	}
}

func TestAllowedHostSupportsDefaultPortAndCanonicalIPv6(t *testing.T) {
	tests := []struct {
		name string
		addr *net.TCPAddr
		host string
		want int
	}{
		{"portless HTTP host", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}, "127.0.0.1", http.StatusOK},
		{"canonical IPv6 with port", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 8080}, "[0:0:0:0:0:0:0:1]:8080", http.StatusOK},
		{"portless IPv6 default HTTP port", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 80}, "[::1]", http.StatusOK},
		{"malformed IPv6 host", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 80}, "[[::1]]", http.StatusMisdirectedRequest},
		{"unbracketed IPv6 host", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 80}, "::1", http.StatusMisdirectedRequest},
		{"portless non-default port", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}, "127.0.0.1", http.StatusMisdirectedRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, err := NewHandler(staticReader{}, tt.addr)
			if err != nil {
				t.Fatal(err)
			}
			if got := request(handler, http.MethodGet, pathHealth, tt.host).Code; got != tt.want {
				t.Fatalf("health status for Host %q = %d, want %d", tt.host, got, tt.want)
			}
		})
	}
}

func TestRemoteDefaultHostPortDependsOnHTTPS(t *testing.T) {
	for _, tt := range []struct {
		port int
		host string
		want int
	}{
		{443, "example.org", http.StatusOK},
		{80, "example.org", http.StatusMisdirectedRequest},
		{80, "example.org:80", http.StatusOK},
	} {
		handler, err := NewRemoteHandler(staticReader{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tt.port}, "example.org")
		if err != nil {
			t.Fatal(err)
		}
		if got := request(handler, http.MethodGet, pathHealth, tt.host).Code; got != tt.want {
			t.Errorf("remote port %d Host %q = %d, want %d", tt.port, tt.host, got, tt.want)
		}
	}
}

func TestOpenAPISpecParsesAndDeclaresRoutes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		OpenAPI string                    `yaml:"openapi"`
		Paths   map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse OpenAPI: %v", err)
	}
	if document.OpenAPI != "3.1.0" {
		t.Errorf("OpenAPI version = %q", document.OpenAPI)
	}
	for _, path := range []string{pathHealth, pathHistory} {
		if _, ok := document.Paths[path]["get"]; !ok {
			t.Errorf("OpenAPI does not declare GET %s", path)
		}
	}
}

type staticReader struct {
	page history.Page
}

func (r staticReader) HistoryPage(context.Context, history.Filter, int, string) (history.Page, error) {
	return r.page, nil
}

func TestHistoryResponseSerializesEmptyCollectionsAsArrays(t *testing.T) {
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	handler, err := NewHandler(staticReader{page: history.Page{Entries: []history.Entry{{
		CheckID:   1,
		RunID:     1,
		CheckedAt: at,
		Result: report.Result{
			Endpoint: "api",
			Decision: policy.Pass,
			Observation: probe.Observation{
				Endpoint:   "api",
				Address:    "api.example:443",
				ServerName: "api.example",
				StartedAt:  at,
				TLS:        &probe.TLSState{Version: "1.3"},
			},
			Drift: &report.Drift{ComparedWith: at},
		},
	}}}}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	response := request(handler, http.MethodGet, pathHistory, "127.0.0.1:8080")
	if response.Code != http.StatusOK {
		t.Fatalf("response: status=%d body=%s", response.Code, response.Body)
	}
	body := response.Body.String()
	for _, field := range []string{`"findings":[]`, `"verified_chain":[]`, `"changes":[]`} {
		if !strings.Contains(body, field) {
			t.Errorf("response missing %s: %s", field, body)
		}
	}
}

func TestHistoryResponsePreservesResumptionEvidence(t *testing.T) {
	tests := []struct {
		name, field, want string
	}{
		{"before M11", "", ""},
		{"fresh handshake", `,"did_resume":false`, "false"},
		{"resumed handshake", `,"did_resume":true`, "true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded := fmt.Sprintf(`{"endpoint":"api","decision":"pass","observation":{"tls":{"version":"1.3","cipher_suite":"TLS_AES_128_GCM_SHA256","verified_chain":[],"client_certificate_requested":false,"client_certificate_presented":false%s}}}`, tt.field)
			var result report.Result
			if err := json.Unmarshal([]byte(encoded), &result); err != nil {
				t.Fatal(err)
			}
			handler, err := NewHandler(staticReader{page: history.Page{Entries: []history.Entry{{Result: result}}}},
				&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
			if err != nil {
				t.Fatal(err)
			}
			response := request(handler, http.MethodGet, pathHistory, "127.0.0.1:8080")
			if response.Code != http.StatusOK {
				t.Fatalf("response: status=%d body=%s", response.Code, response.Body)
			}
			var body struct {
				Items []struct {
					Observation struct {
						TLS map[string]json.RawMessage `json:"tls"`
					} `json:"observation"`
				} `json:"items"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if len(body.Items) != 1 {
				t.Fatalf("items = %+v", body.Items)
			}
			got, present := body.Items[0].Observation.TLS["did_resume"]
			if present != (tt.want != "") || string(got) != tt.want {
				t.Errorf("did_resume = %s (present=%t), want %q", got, present, tt.want)
			}
		})
	}
}

type failingReader struct{}

func (failingReader) HistoryPage(context.Context, history.Filter, int, string) (history.Page, error) {
	return history.Page{}, errors.New("private database detail")
}

func TestHistoryQueryFailureDoesNotLeakDatabaseError(t *testing.T) {
	handler, err := NewHandler(failingReader{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	response := request(handler, http.MethodGet, pathHistory, "127.0.0.1:8080")
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "private database detail") {
		t.Fatalf("response: status=%d body=%s", response.Code, response.Body)
	}
}
