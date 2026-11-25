package monitor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

func TestWebhookSignsRetriesAndAcknowledgesTransitions(t *testing.T) {
	secret := []byte("a-disposable-test-secret")
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, secret, 0600); err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	bodies := make(chan []byte, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		if got, want := r.Header.Get("X-TLSWatch-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)); got != want {
			t.Errorf("signature = %q, want %q", got, want)
		}
		var event history.MonitorEvent
		if err := json.Unmarshal(body, &event); err != nil || r.Header.Get("X-TLSWatch-Event-ID") != event.ID {
			t.Errorf("event header/body: %+v, %v", event, err)
		}
		bodies <- body
		w.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	sink, err := NewWebhook(server.URL, secretFile, "")
	if err != nil {
		t.Fatal(err)
	}
	store, err := history.Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Now()
	makeRun := func(decision policy.Status) report.Report {
		return report.New("profile.yaml", at, []report.Result{{
			Endpoint: "api", Decision: decision,
			Observation: probe.Observation{Endpoint: "api", Address: "localhost:443", StartedAt: at},
		}})
	}
	opts := history.MonitorOptions{MaxRuns: 2, Notify: true, SinkID: sink.SinkID()}
	first, second := makeRun(policy.Pass), makeRun(policy.Fail)
	if err := store.RecordMonitor(&first, opts); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordMonitor(&second, opts); err != nil {
		t.Fatal(err)
	}
	if err := sink.DeliverPending(context.Background(), store, "profile.yaml"); err == nil {
		t.Fatal("failed response unexpectedly acknowledged")
	}
	firstBody := <-bodies
	other, err := NewWebhook(server.URL+"/other", secretFile, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.DeliverPending(context.Background(), store, "profile.yaml"); err == nil || len(bodies) != 0 {
		t.Fatalf("event sent to a different sink: extra requests=%d error=%v", len(bodies), err)
	}
	status.Store(http.StatusNoContent)
	if err := sink.DeliverPending(context.Background(), store, "profile.yaml"); err != nil {
		t.Fatal(err)
	}
	if secondBody := <-bodies; string(firstBody) != string(secondBody) {
		t.Fatalf("retry changed event payload: %q vs %q", firstBody, secondBody)
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("event not acknowledged: %+v %v", pending, err)
	}
}

func TestWebhookDeliversBoundedBatchAndStopsOnFailure(t *testing.T) {
	for _, tt := range []struct {
		name                 string
		events               int
		failAt, first, total int32
	}{
		{"bounded healthy batch", 35, 0, 32, 35},
		{"first delivery failure", 3, 2, 2, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			secretFile := filepath.Join(dir, "secret")
			if err := os.WriteFile(secretFile, []byte("a-disposable-test-secret"), 0600); err != nil {
				t.Fatal(err)
			}
			var requests, failAt atomic.Int32
			failAt.Store(tt.failAt)
			ids := make(chan string, 40)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ids <- r.Header.Get("X-TLSWatch-Event-ID")
				if requests.Add(1) == failAt.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			sink, err := NewWebhook(server.URL, secretFile, "")
			if err != nil {
				t.Fatal(err)
			}
			defer sink.CloseIdleConnections()
			store, err := history.Open(filepath.Join(dir, "history.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			at := time.Now()
			options := history.MonitorOptions{MaxRuns: 10, Notify: true, SinkID: sink.SinkID()}
			for i := 0; i <= tt.events; i++ {
				decision := policy.Pass
				if i%2 != 0 {
					decision = policy.Fail
				}
				run := report.New("profile.yaml", at, []report.Result{{
					Endpoint: "api", Decision: decision,
					Observation: probe.Observation{Endpoint: "api", Address: "localhost:443", StartedAt: at},
				}})
				if err := store.RecordMonitor(&run, options); err != nil {
					t.Fatal(err)
				}
				at = at.Add(time.Minute)
			}
			err = sink.DeliverPending(context.Background(), store, "profile.yaml")
			if (err != nil) != (tt.failAt != 0) {
				t.Fatalf("first delivery error = %v", err)
			}
			if got := requests.Load(); got != tt.first {
				t.Fatalf("first batch requests = %d, want %d", got, tt.first)
			}
			pending, err := store.PendingMonitorEvent("profile.yaml")
			if err != nil || pending == nil {
				t.Fatalf("remaining pending event = %+v, error = %v", pending, err)
			}
			var lastID string
			for i := int32(0); i < tt.first; i++ {
				lastID = <-ids
			}
			if tt.failAt != 0 && pending.ID != lastID {
				t.Fatalf("failed event was not retained: pending=%s failed=%s", pending.ID, lastID)
			}
			failAt.Store(0)
			if err := sink.DeliverPending(context.Background(), store, "profile.yaml"); err != nil {
				t.Fatal(err)
			}
			if got := requests.Load(); got != tt.total {
				t.Fatalf("total delivery count = %d, want %d", got, tt.total)
			}
			if firstRetryID := <-ids; tt.failAt != 0 && firstRetryID != pending.ID {
				t.Fatalf("retry skipped failed event: got %s, want %s", firstRetryID, pending.ID)
			}
			if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
				t.Fatalf("outbox not drained: %+v, %v", pending, err)
			}
			if err := sink.DeliverPending(context.Background(), store, "profile.yaml"); err != nil {
				t.Fatal(err)
			}
			if got := requests.Load(); got != tt.total {
				t.Fatalf("empty outbox caused extra requests: got %d, want %d", got, tt.total)
			}
		})
	}
}

func TestWebhookRejectsUnsafeInputs(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("a-disposable-test-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, rawURL := range []string{
		"http://example.org/hook", "https://user:pass@example.org/hook", "https://example.org/hook#fragment",
	} {
		if _, err := NewWebhook(rawURL, secretFile, ""); err == nil {
			t.Errorf("unsafe webhook URL %q accepted", rawURL)
		}
	}
	if err := os.WriteFile(secretFile, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWebhook("http://127.0.0.1:8080/", secretFile, ""); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestWebhookAddsExplicitCARoot(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte("a-disposable-test-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	sink, err := NewWebhook(server.URL, secretFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	response, err := sink.client.Get(server.URL)
	if err != nil {
		t.Fatalf("request with explicit CA failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("response status = %s", response.Status)
	}
	if _, err := NewWebhook(server.URL, secretFile, filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("missing CA file accepted")
	}
	invalidCA := filepath.Join(dir, "invalid-ca.pem")
	if err := os.WriteFile(invalidCA, []byte("not PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWebhook(server.URL, secretFile, invalidCA); err == nil {
		t.Fatal("CA bundle without certificates accepted")
	}
}
