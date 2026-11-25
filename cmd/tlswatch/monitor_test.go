package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

type monitorOutput chan string

func (w monitorOutput) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

func waitMonitorOutput(t *testing.T, messages <-chan string, want string) {
	t.Helper()
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	for {
		select {
		case message := <-messages:
			if strings.Contains(message, want) {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %q", want)
		}
	}
}

func TestMonitorSendsOnlyTransitionsAndStopsGracefully(t *testing.T) {
	ca := testpki.NewCA(t, "monitor CA")
	dir := labDir(t, ca)
	var status atomic.Int32
	status.Store(http.StatusOK)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Localhost(time.Time{}).TLS}, MinVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	events := make(chan history.MonitorEvent, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event history.MonitorEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	secret := testpki.WriteFile(t, dir, "secret", []byte("disposable-test-secret"))
	path := writeProfile(t, dir, endpointYAML("api", server.Listener.Addr().String(),
		"    http: {path: /, expect_status: 200}\n"))
	db := filepath.Join(dir, "monitor.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout, stderr := make(monitorOutput, 100), make(monitorOutput, 100)
	done := make(chan error, 1)
	go func() {
		code, err := monitorCommand(ctx, []string{
			"-profiles", path, "-db", db, "-interval", "1s", "-jitter", "0",
			"-webhook", hook.URL, "-webhook-secret-file", secret,
		}, stdout, stderr, nil)
		if code != exitPass && err == nil {
			err = fmt.Errorf("monitor exited with code %d", code)
		}
		done <- err
	}()
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	status.Store(http.StatusServiceUnavailable)
	waitMonitorOutput(t, stdout, "0 passed, 1 failed")
	select {
	case event := <-events:
		if event.Previous != policy.Pass || event.Current != policy.Fail {
			t.Fatalf("failure event = %+v", event)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no failure event")
	}
	status.Store(http.StatusOK)
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	select {
	case event := <-events:
		if event.Previous != policy.Fail || event.Current != policy.Pass {
			t.Fatalf("recovery event = %+v", event)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no recovery event")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("monitor did not stop")
	}
}

func TestMonitorContinuesRecordingWhenWebhookIsUnavailable(t *testing.T) {
	ca := testpki.NewCA(t, "outage monitor CA")
	dir := labDir(t, ca)
	var status atomic.Int32
	status.Store(http.StatusOK)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Localhost(time.Time{}).TLS}, MinVersion: tls.VersionTLS12}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hook.Close()
	secret := testpki.WriteFile(t, dir, "secret", []byte("disposable-test-secret"))
	path := writeProfile(t, dir, endpointYAML("api", server.Listener.Addr().String(), "    http: {path: /, expect_status: 200}\n"))
	db := filepath.Join(dir, "monitor.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout, stderr := make(monitorOutput, 100), make(monitorOutput, 100)
	done := make(chan error, 1)
	go func() {
		code, err := monitorCommand(ctx, []string{
			"-profiles", path, "-db", db, "-interval", "1s", "-jitter", "0",
			"-webhook", hook.URL, "-webhook-secret-file", secret,
		}, stdout, stderr, nil)
		if code != exitPass && err == nil {
			err = fmt.Errorf("monitor exited with code %d", code)
		}
		done <- err
	}()
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	status.Store(http.StatusServiceUnavailable)
	waitMonitorOutput(t, stdout, "0 passed, 1 failed")
	waitMonitorOutput(t, stdout, "0 passed, 1 failed")
	waitMonitorOutput(t, stderr, "webhook delivery failed")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("monitor did not stop")
	}
	store, err := history.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	entries, queryErr := store.History("", 10)
	pending, pendingErr := store.PendingMonitorEvent(filepath.ToSlash(filepath.Clean(path)))
	closeErr := store.Close()
	if err := errors.Join(queryErr, pendingErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if len(entries) < 3 || pending == nil {
		t.Fatalf("outage stopped cycle recording or lost pending event: runs=%d pending=%+v", len(entries), pending)
	}
}

func TestMonitorReloadKeepsLastGoodTrustOnInvalidFiles(t *testing.T) {
	ca := testpki.NewCA(t, "reload CA")
	nextCA := testpki.NewCA(t, "rotated CA")
	dir := labDir(t, ca)
	firstCert := ca.Localhost(time.Time{}).TLS
	nextCert := nextCA.Localhost(time.Time{}).TLS
	nextClient := nextCA.Client("rotated monitor client")
	var current atomic.Pointer[tls.Certificate]
	current.Store(&firstCert)
	var clientIssuer atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		clientIssuer.Store(r.TLS.PeerCertificates[0].Issuer.CommonName)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(ca.Cert)
	clientRoots.AddCert(nextCA.Cert)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientRoots,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return current.Load(), nil
		},
	}
	server.StartTLS()
	defer server.Close()
	path := writeProfile(t, dir, endpointYAML("api", server.Listener.Addr().String(),
		"    client_certificate: {cert_file: client.pem, key_file: client-key.pem}\n    http: {path: /, expect_status: 200}\n"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout, stderr := make(monitorOutput, 100), make(monitorOutput, 100)
	reload := make(chan os.Signal, 2)
	done := make(chan error, 1)
	go func() {
		code, err := monitorCommand(ctx, []string{"-profiles", path, "-db", filepath.Join(dir, "monitor.db"),
			"-interval", "1s", "-jitter", "0"}, stdout, stderr, reload)
		if code != exitPass && err == nil {
			err = fmt.Errorf("monitor exited with code %d", code)
		}
		done <- err
	}()
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	reload <- os.Interrupt
	waitMonitorOutput(t, stderr, "reload failed; keeping previous configuration")
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	if err := os.WriteFile(caPath, nextCA.CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client.pem"), nextClient.CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client-key.pem"), nextClient.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	reload <- os.Interrupt
	waitMonitorOutput(t, stdout, "configuration reloaded")
	current.Store(&nextCert)
	waitMonitorOutput(t, stdout, "1 passed, 0 failed")
	if got, _ := clientIssuer.Load().(string); got != "rotated CA" {
		t.Fatalf("client certificate issuer = %q, want rotated CA", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("monitor did not stop")
	}
}

func TestMonitorCancellationDoesNotRecordPartialCycle(t *testing.T) {
	ca := testpki.NewCA(t, "cancel CA")
	dir := labDir(t, ca)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		_, _ = io.Copy(io.Discard, conn)
	}()
	path := writeProfile(t, dir, endpointYAML("api", listener.Addr().String(), ""))
	db := filepath.Join(dir, "monitor.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		code, err := monitorCommand(ctx, []string{"-profiles", path, "-db", db}, io.Discard, io.Discard, nil)
		if code != exitPass && err == nil {
			err = fmt.Errorf("monitor exited with code %d", code)
		}
		done <- err
	}()
	select {
	case <-accepted:
	case <-time.After(8 * time.Second):
		t.Fatal("monitor did not connect")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("monitor did not stop after cancellation")
	}
	store, err := history.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	entries, queryErr := store.History("", 10)
	closeErr := store.Close()
	if queryErr != nil || closeErr != nil || len(entries) != 0 {
		t.Fatalf("canceled cycle history = %+v, query=%v close=%v", entries, queryErr, closeErr)
	}
}

func TestMonitorRejectsInvalidSettings(t *testing.T) {
	for _, args := range [][]string{
		{"monitor"},
		{"monitor", "-profiles", "profile.yaml", "-db", "history.db", "-jitter", "NaN"},
		{"monitor", "-profiles", "profile.yaml", "-db", "history.db", "-max-runs", "0"},
		{"monitor", "-profiles", "profile.yaml", "-db", "history.db", "-webhook", "https://example.org"},
		{"monitor", "-profiles", "profile.yaml", "-db", "history.db", "-webhook-ca-file", "ca.pem"},
	} {
		code, _, stderr := runCLI(args...)
		if code != exitError || stderr == "" {
			t.Errorf("args %v: exit=%d, stderr=%q", args, code, stderr)
		}

	}
}

func TestMonitorRejectsDifferentDestinationForPendingEvents(t *testing.T) {
	ca := testpki.NewCA(t, "pending monitor CA")
	dir := labDir(t, ca)
	path := writeProfile(t, dir, endpointYAML("api", "127.0.0.1:443", ""))
	db := filepath.Join(dir, "monitor.db")
	secret := testpki.WriteFile(t, dir, "secret", []byte("disposable-test-secret"))
	store, err := history.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	options := history.MonitorOptions{MaxRuns: 10, Notify: true, SinkID: "previous-sink"}
	for _, status := range []policy.Status{policy.Pass, policy.Fail} {
		run := report.New(path, now, []report.Result{{
			Endpoint: "api", Decision: status,
			Observation: probe.Observation{Endpoint: "api", Address: "127.0.0.1:443", ServerName: "localhost", StartedAt: now},
		}})
		if err := store.RecordMonitor(&run, options); err != nil {
			store.Close()
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI("monitor", "-profiles", path, "-db", db,
		"-webhook", "https://example.org/hook", "-webhook-secret-file", secret)
	if code != exitError || !strings.Contains(stderr, "pending webhook events belong to a different destination") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}
