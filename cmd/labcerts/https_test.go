package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

type labHTTPSFixture struct {
	outDir            string
	endpoint          string
	port              string
	listenerAddr      string
	root              *x509.Certificate
	intermediate      *x509.Certificate
	serverCert        *x509.Certificate
	clientCertificate tls.Certificate
}

func newLabHTTPSFixture(t *testing.T, handler http.Handler) *labHTTPSFixture {
	return newLabHTTPSFixtureWithClientAuth(t, handler, false)
}

func newLabMTLSFixture(t *testing.T, handler http.Handler) *labHTTPSFixture {
	return newLabHTTPSFixtureWithClientAuth(t, handler, true)
}

func newLabHTTPSFixtureWithClientAuth(t *testing.T, handler http.Handler, requireClientCertificate bool) *labHTTPSFixture {
	t.Helper()

	out := filepath.Join(t.TempDir(), "generated")
	if err := generate(out, time.Now()); err != nil {
		t.Fatal(err)
	}
	serverCertificate, err := tls.LoadX509KeyPair(
		filepath.Join(out, "server-chain.pem"),
		filepath.Join(out, "server-key.pem"),
	)
	if err != nil {
		t.Fatal(err)
	}
	root := readCertificate(t, out, "ca.pem")
	clientCertificate, err := tls.LoadX509KeyPair(
		filepath.Join(out, "client-chain.pem"),
		filepath.Join(out, "client-key.pem"),
	)
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(root)

	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		ClientCAs:    clientRoots,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	if requireClientCertificate {
		server.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return &labHTTPSFixture{
		outDir:            out,
		endpoint:          "https://" + net.JoinHostPort("localhost", port) + "/",
		port:              port,
		listenerAddr:      server.Listener.Addr().String(),
		root:              root,
		intermediate:      readCertificate(t, out, "intermediate.pem"),
		serverCert:        readCertificate(t, out, "server.pem"),
		clientCertificate: clientCertificate,
	}
}

func (fixture *labHTTPSFixture) newClient(t *testing.T, roots *x509.CertPool, certificates ...tls.Certificate) *http.Client {
	t.Helper()

	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			RootCAs:      roots,
			Certificates: certificates,
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
		// Dial locally while retaining the URL hostname for TLS verification.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fixture.listenerAddr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

func (fixture *labHTTPSFixture) newClientWithCertificate(t *testing.T, roots *x509.CertPool, certificate tls.Certificate) *http.Client {
	client := fixture.newClient(t, roots)
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &certificate, nil
	}
	return client
}

func (fixture *labHTTPSFixture) endpointFor(host string) string {
	return "https://" + net.JoinHostPort(host, fixture.port) + "/"
}

func requestError(ctx context.Context, client *http.Client, endpoint string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if response != nil {
		if closeErr := response.Body.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}

func assertUnverifiedServerCertificate(t *testing.T, err error, want *x509.Certificate) {
	t.Helper()
	var verificationErr *tls.CertificateVerificationError
	if !errors.As(err, &verificationErr) {
		t.Fatalf("expected TLS certificate verification error, got %v", err)
	}
	certs := verificationErr.UnverifiedCertificates
	if len(certs) == 0 || !bytes.Equal(certs[0].Raw, want.Raw) {
		t.Fatalf("unexpected unverified peer certificates: %#v", certs)
	}
}

func TestVerifiedHTTPSRequest(t *testing.T) {
	fixture := newLabHTTPSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, "verified lab response"); err != nil {
			t.Errorf("write HTTPS response: %v", err)
		}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := fixture.newClient(t, roots)

	response, err := client.Get(fixture.endpoint)
	if err != nil {
		t.Fatalf("make verified HTTPS request: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTPS response: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "verified lab response" {
		t.Fatalf("unexpected HTTPS response: status=%d body=%q", response.StatusCode, body)
	}
	if response.TLS == nil || response.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %#v", response.TLS)
	}
	if len(response.TLS.VerifiedChains) != 1 || len(response.TLS.VerifiedChains[0]) != 3 {
		t.Fatalf("expected a verified server-to-lab-CA chain, got %#v", response.TLS.VerifiedChains)
	}
}

func TestHTTPSVerificationFailures(t *testing.T) {
	fixture := newLabHTTPSFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	wrongRootDir := filepath.Join(t.TempDir(), "wrong-root")
	if err := generate(wrongRootDir, time.Now()); err != nil {
		t.Fatal(err)
	}
	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(readCertificate(t, wrongRootDir, "ca.pem"))

	t.Run("wrong root reports unverified certificate", func(t *testing.T) {
		client := fixture.newClient(t, wrongRoots)
		err := requestError(context.Background(), client, fixture.endpoint)
		if err == nil {
			t.Fatal("expected request to fail with an untrusted root")
		}
		var authorityErr x509.UnknownAuthorityError
		if !errors.As(err, &authorityErr) {
			t.Fatalf("expected unknown-authority error, got %v", err)
		}
		assertUnverifiedServerCertificate(t, err, fixture.serverCert)
	})

	t.Run("wrong hostname reports unverified certificate", func(t *testing.T) {
		roots := x509.NewCertPool()
		roots.AddCert(fixture.root)
		client := fixture.newClient(t, roots)
		err := requestError(context.Background(), client, fixture.endpointFor("wrong.example"))
		if err == nil {
			t.Fatal("expected request to fail hostname verification")
		}
		var hostnameErr x509.HostnameError
		if !errors.As(err, &hostnameErr) {
			t.Fatalf("expected hostname verification error, got %v", err)
		}
		assertUnverifiedServerCertificate(t, err, fixture.serverCert)
	})
}

func TestHTTPSMissingIntermediateIsRejected(t *testing.T) {
	out := filepath.Join(t.TempDir(), "generated")
	if err := generate(out, time.Now()); err != nil {
		t.Fatal(err)
	}
	leafOnly, err := tls.LoadX509KeyPair(filepath.Join(out, "server.pem"), filepath.Join(out, "server-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler reached without a verifiable chain")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{leafOnly}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	fixture := &labHTTPSFixture{listenerAddr: server.Listener.Addr().String()}
	_, port, err := net.SplitHostPort(fixture.listenerAddr)
	if err != nil {
		t.Fatal(err)
	}
	fixture.port = port

	roots := x509.NewCertPool()
	roots.AddCert(readCertificate(t, out, "ca.pem"))
	err = requestError(context.Background(), fixture.newClient(t, roots), fixture.endpointFor("localhost"))
	var authorityErr x509.UnknownAuthorityError
	if !errors.As(err, &authorityErr) {
		t.Fatalf("expected unknown authority for a leaf-only server, got %v", err)
	}
	assertUnverifiedServerCertificate(t, err, readCertificate(t, out, "server.pem"))
}

func TestHTTPSRequestDeadline(t *testing.T) {
	started := make(chan struct{})
	fixture := newLabHTTPSFixture(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := fixture.newClient(t, roots)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- requestError(ctx, client, fixture.endpoint)
	}()
	waitForRequestStart(t, started, result)
	err, ok := waitForRequestResult(result)
	if !ok {
		t.Fatal("request did not finish after its deadline")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

func TestHTTPSRequestCancellation(t *testing.T) {
	started := make(chan struct{})
	fixture := newLabHTTPSFixture(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := fixture.newClient(t, roots)

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- requestError(ctx, client, fixture.endpoint)
	}()
	waitForRequestStart(t, started, result)
	cancel()
	err, ok := waitForRequestResult(result)
	if !ok {
		t.Fatal("request did not finish after cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected request cancellation, got %v", err)
	}
}

func waitForRequestStart(t *testing.T, started <-chan struct{}, result <-chan error) {
	t.Helper()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("request finished before reaching the handler: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach the handler")
	}
}

func waitForRequestResult(result <-chan error) (error, bool) {
	select {
	case err := <-result:
		return err, true
	case <-time.After(5 * time.Second):
		return nil, false
	}
}
