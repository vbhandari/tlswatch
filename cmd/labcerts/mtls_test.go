package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMTLSRequestWithClientCertificate(t *testing.T) {
	fixture := newLabMTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) != 1 ||
			len(r.TLS.VerifiedChains[0]) != 3 {
			http.Error(w, "client certificate was not verified", http.StatusInternalServerError)
			return
		}
		if _, err := io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName); err != nil {
			t.Errorf("write client identity: %v", err)
		}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := fixture.newClient(t, roots, fixture.clientCertificate)

	response, err := client.Get(fixture.endpoint)
	if err != nil {
		t.Fatalf("make mTLS request with client certificate: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read mTLS response: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "TLS Watch disposable lab client" {
		t.Fatalf("unexpected mTLS response: status=%d body=%q", response.StatusCode, body)
	}
	if response.TLS == nil || len(response.TLS.VerifiedChains) != 1 ||
		len(response.TLS.VerifiedChains[0]) != 3 {
		t.Fatalf("expected a verified server certificate chain, got %#v", response.TLS)
	}
}

func TestMTLSRejectsMissingClientCertificate(t *testing.T) {
	handlerCalled := make(chan struct{}, 1)
	fixture := newLabMTLSFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		handlerCalled <- struct{}{}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)
	client := fixture.newClient(t, roots)

	response, err := client.Get(fixture.endpoint)
	if response != nil {
		response.Body.Close()
		t.Fatal("server returned an HTTP response without a client certificate")
	}
	if err == nil {
		t.Fatal("expected mTLS handshake to reject the missing client certificate")
	}
	if !strings.Contains(err.Error(), "certificate required") {
		t.Fatalf("expected TLS certificate-required rejection, got %v", err)
	}
	select {
	case <-handlerCalled:
		t.Fatal("HTTP handler ran without an authenticated client")
	default:
	}
}

func TestMTLSRejectsInvalidClientCertificates(t *testing.T) {
	handlerCalled := make(chan struct{}, 1)
	fixture := newLabMTLSFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		handlerCalled <- struct{}{}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)

	otherOut := filepath.Join(t.TempDir(), "other-lab")
	if err := generate(otherOut, time.Now()); err != nil {
		t.Fatal(err)
	}
	untrustedCertificate, err := tls.LoadX509KeyPair(
		filepath.Join(otherOut, "client-chain.pem"),
		filepath.Join(otherOut, "client-key.pem"),
	)
	if err != nil {
		t.Fatal(err)
	}
	caKey := readLabCAKey(t, fixture.outDir)
	now := time.Now()
	wrongUsageCertificate := createLabClientCertificate(
		t, fixture, caKey, "wrong-usage", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		now.Add(-5*time.Minute), now.Add(12*time.Hour),
	)
	expiredCertificate := createLabClientCertificate(
		t, fixture, caKey, "expired-client", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		now.Add(-2*time.Hour), now.Add(-time.Hour),
	)

	for _, test := range []struct {
		name        string
		certificate tls.Certificate
	}{
		{"untrusted issuer", untrustedCertificate},
		{"server-only EKU", wrongUsageCertificate},
		{"expired certificate", expiredCertificate},
	} {
		leaf, err := x509.ParseCertificate(test.certificate.Certificate[0])
		if err != nil {
			t.Fatalf("parse %s: %v", test.name, err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err == nil {
			t.Fatalf("%s unexpectedly verifies for client authentication", test.name)
		}
		t.Run(test.name, func(t *testing.T) {
			client := fixture.newClientWithCertificate(t, roots, test.certificate)
			response, err := client.Get(fixture.endpoint)
			if response != nil {
				response.Body.Close()
				t.Fatal("server returned an HTTP response for an invalid client certificate")
			}
			if err == nil {
				t.Fatal("expected invalid client certificate to fail the TLS handshake")
			}
			if !strings.Contains(strings.ToLower(err.Error()), "certificate") {
				t.Fatalf("expected TLS certificate rejection, got %v", err)
			}
			select {
			case <-handlerCalled:
				t.Fatal("HTTP handler ran for an invalid client certificate")
			default:
			}
		})
	}
}

func TestMTLSAuthorizationEnforcement(t *testing.T) {
	const allowedClient = "TLS Watch disposable lab client"
	fixture := newLabMTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) != 1 ||
			len(r.TLS.VerifiedChains[0]) != 3 {
			http.Error(w, "client was not authenticated", http.StatusUnauthorized)
			return
		}
		if r.TLS.PeerCertificates[0].Subject.CommonName != allowedClient || r.URL.Path != "/protected" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if _, err := io.WriteString(w, "protected lab data"); err != nil {
			t.Errorf("write protected response: %v", err)
		}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(fixture.root)

	authorizedClient := fixture.newClient(t, roots, fixture.clientCertificate)
	response, err := authorizedClient.Get(fixture.endpoint + "protected")
	if err != nil {
		t.Fatalf("authorized mTLS request: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatalf("read authorized response: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "protected lab data" {
		t.Fatalf("unexpected authorized response: status=%d body=%q", response.StatusCode, body)
	}

	now := time.Now()
	unauthorizedCertificate := createLabClientCertificate(
		t, fixture, readLabCAKey(t, fixture.outDir), "unprivileged lab client",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		now.Add(-5*time.Minute), now.Add(12*time.Hour),
	)
	unauthorizedClient := fixture.newClientWithCertificate(t, roots, unauthorizedCertificate)
	for attempt := 1; attempt <= 2; attempt++ {
		response, err := unauthorizedClient.Get(fixture.endpoint + "protected")
		if err != nil {
			t.Fatalf("unauthorized mTLS request %d: %v", attempt, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatalf("read unauthorized response %d: %v", attempt, err)
		}
		if response.StatusCode != http.StatusForbidden || strings.Contains(string(body), "protected lab data") {
			t.Fatalf("authorization was not enforced on attempt %d: status=%d body=%q", attempt, response.StatusCode, body)
		}
		if response.TLS == nil || len(response.TLS.VerifiedChains) != 1 ||
			len(response.TLS.VerifiedChains[0]) != 3 {
			t.Fatalf("expected authenticated TLS for denied request %d, got %#v", attempt, response.TLS)
		}
	}
}

func readLabCAKey(t *testing.T, dir string) *ecdsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "intermediate-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		t.Fatal("invalid intermediate CA private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("intermediate CA private key is not ECDSA")
	}
	return key
}

func createLabClientCertificate(
	t *testing.T,
	fixture *labHTTPSFixture,
	caKey *ecdsa.PrivateKey,
	commonName string,
	extKeyUsages []x509.ExtKeyUsage,
	notBefore, notAfter time.Time,
) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := serialNumber()
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extKeyUsages,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, fixture.intermediate, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, fixture.intermediate.Raw}, PrivateKey: key, Leaf: leaf}
}
