package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

func TestServeRemoteRequiresMTLSAndServesReadOnlyAPI(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "remote client and server CA")
	otherCA := testpki.NewCA(t, "untrusted CA")
	server := ca.Localhost(time.Time{})
	client := ca.Client("authorized")
	untrusted := otherCA.Client("untrusted")
	db := filepath.Join(dir, "history.db")
	store, err := history.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	certPath := testpki.WriteFile(t, dir, "server.pem", server.ChainPEM)
	keyPath := testpki.WriteFile(t, dir, "server-key.pem", server.KeyPEM)
	caPath := testpki.WriteFile(t, dir, "client-ca.pem", ca.CertPEM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	output := make(monitorOutput, 4)
	done := make(chan error, 1)
	go func() {
		done <- serveRemote(ctx, []string{
			"-db", db, "-listen", "127.0.0.1:0", "-host", "127.0.0.1",
			"-server-cert", certPath, "-server-key", keyPath, "-client-ca", caPath,
		}, output, io.Discard)
	}()
	var base string
	select {
	case line := <-output:
		base = strings.TrimSpace(strings.TrimPrefix(line, "Remote history API listening at "))
	case err := <-done:
		t.Fatalf("server exited before listening: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	request := func(pair *tls.Certificate, maxVersion uint16, path string) (*http.Response, error) {
		config := &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
		if pair != nil {
			config.Certificates = []tls.Certificate{*pair}
		}
		transport := &http.Transport{TLSClientConfig: config}
		defer transport.CloseIdleConnections()
		return (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(base + path)
	}
	for _, tt := range []struct {
		name string
		pair *tls.Certificate
		max  uint16
	}{
		{"missing client certificate", nil, 0},
		{"untrusted client certificate", &untrusted.TLS, 0},
		{"TLS 1.2", &client.TLS, tls.VersionTLS12},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := request(tt.pair, tt.max, "/api/v1/history")
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatal("unauthorized or obsolete TLS connection was accepted")
			}
		})
	}
	for _, path := range []string{"/api/v1/history", "/explorer", "/explorer.js", "/explorer.css"} {
		resp, err := request(&client.TLS, 0, path)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil || resp.StatusCode != http.StatusOK || len(body) == 0 ||
			resp.TLS.Version != tls.VersionTLS13 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d body=%q read=%v close=%v", path, resp.StatusCode, body, readErr, closeErr)
		}
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool(), Certificates: []tls.Certificate{client.TLS}, MinVersion: tls.VersionTLS13,
	}}
	defer transport.CloseIdleConnections()
	for _, tt := range []struct {
		method, host string
		status       int
	}{
		{http.MethodGet, "attacker.example", http.StatusMisdirectedRequest},
		{http.MethodPost, "", http.StatusMethodNotAllowed},
	} {
		req, err := http.NewRequest(tt.method, base+"/api/v1/history", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tt.host != "" {
			req.Host = tt.host
		}
		resp, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tt.status {
			t.Fatalf("%s host %q: status = %d, want %d", tt.method, tt.host, resp.StatusCode, tt.status)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote server did not stop")
	}
}

func TestServeRemoteRejectsCertificateHostMismatch(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.NewCA(t, "remote CA")
	server := ca.Localhost(time.Time{})
	code, _, stderr := runCLI("serve-remote", "-db", filepath.Join(dir, "missing.db"),
		"-host", "wrong.example", "-server-cert", testpki.WriteFile(t, dir, "cert.pem", server.CertPEM),
		"-server-key", testpki.WriteFile(t, dir, "key.pem", server.KeyPEM),
		"-client-ca", testpki.WriteFile(t, dir, "ca.pem", ca.CertPEM))
	if code != exitError || !strings.Contains(stderr, "server certificate does not match -host") {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); !os.IsNotExist(err) {
		t.Fatalf("invalid configuration created a database: %v", err)
	}
}

func TestServeRemoteRejectsInvalidServerCertificate(t *testing.T) {
	now := time.Now()
	ca := testpki.NewCA(t, "invalid remote server certificate CA")
	tests := []struct {
		name, want string
		options    testpki.Options
	}{
		{"not yet valid", "server certificate is not currently valid", testpki.Options{
			DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
			NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour),
		}},
		{"expired", "server certificate is not currently valid", testpki.Options{
			DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
			NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour),
		}},
		{"client authentication only", "must include server authentication", testpki.Options{
			DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageClientAuth,
		}},
		{"any extended key usage", "must include server authentication", testpki.Options{
			DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageAny,
		}},
		{"unknown extended key usage", "must include server authentication", testpki.Options{
			DNSNames: []string{"localhost"}, ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x04, 0x06, 0x02, 0x2a, 0x03},
			}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			leaf := ca.Issue(tt.options)
			_, _, stderr := runCLI("serve-remote", "-db", filepath.Join(dir, "missing.db"),
				"-host", "localhost", "-server-cert", testpki.WriteFile(t, dir, "cert.pem", leaf.ChainPEM),
				"-server-key", testpki.WriteFile(t, dir, "key.pem", leaf.KeyPEM),
				"-client-ca", testpki.WriteFile(t, dir, "ca.pem", ca.CertPEM))
			if !strings.Contains(stderr, tt.want) {
				t.Fatalf("serve-remote error = %q, want substring %q", stderr, tt.want)
			}
			if _, err := os.Stat(filepath.Join(dir, "missing.db")); !os.IsNotExist(err) {
				t.Fatalf("invalid server certificate created a database: %v", err)
			}
		})
	}
}
