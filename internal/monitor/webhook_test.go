package monitor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	status := http.StatusServiceUnavailable
	var bodies [][]byte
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
		bodies = append(bodies, body)
		w.WriteHeader(status)
	}))
	defer server.Close()
	sink, err := NewWebhook(server.URL, secretFile)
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
	other, err := NewWebhook(server.URL+"/other", secretFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.DeliverPending(context.Background(), store, "profile.yaml"); err == nil || len(bodies) != 1 {
		t.Fatalf("event sent to a different sink: requests=%d error=%v", len(bodies), err)
	}
	status = http.StatusNoContent
	if err := sink.DeliverPending(context.Background(), store, "profile.yaml"); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || string(bodies[0]) != string(bodies[1]) {
		t.Fatalf("retry changed event payload: %q", bodies)
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("event not acknowledged: %+v %v", pending, err)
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
		if _, err := NewWebhook(rawURL, secretFile); err == nil {
			t.Errorf("unsafe webhook URL %q accepted", rawURL)
		}
	}
	if err := os.WriteFile(secretFile, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWebhook("http://127.0.0.1:8080/", secretFile); err == nil {
		t.Fatal("short secret accepted")
	}
}
