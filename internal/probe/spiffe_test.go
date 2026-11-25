package probe

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

func TestRunVerifiesSPIFFEIdentityBeforeSendingHTTP(t *testing.T) {
	l := newLab(t)
	const identity = "spiffe://prod.example.org/ns/payments/sa/checkout"
	leaf := issueSVID(t, l.ca, identity, nil, x509ServerAuth)
	var requests atomic.Int32
	var serverName atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{leaf.TLS},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    l.ca.Pool(),
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName.Store(hello.ServerName)
			return nil, nil
		},
	}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	e := l.endpoint(t, server.Listener.Addr().String())
	e.ServerName = ""
	e.SPIFFEID = identity
	client := issueSVID(t, l.ca, "spiffe://prod.example.org/ns/payments/sa/probe", nil, x509ClientAuth)
	e.ClientCertificate = &profile.ClientCertificate{
		CertFile: testpki.WriteFile(t, l.dir, "client-svid.pem", client.ChainPEM),
		KeyFile:  testpki.WriteFile(t, l.dir, "client-svid-key.pem", client.KeyPEM),
	}

	obs := observe(t, e)
	if obs.Error != nil || obs.TLS == nil || obs.TLS.SPIFFEIdentity == nil ||
		!obs.TLS.SPIFFEIdentity.Matched || obs.TLS.SPIFFEIdentity.MatchedURI != identity ||
		len(obs.TLS.VerifiedChain[0].URISANs) != 1 || obs.TLS.VerifiedChain[0].URISANs[0] != identity ||
		!obs.TLS.ClientCertificateRequested || !obs.TLS.ClientCertificatePresented {
		t.Fatalf("SPIFFE/mTLS observation = %+v, error = %+v", obs, obs.Error)
	}
	if got, _ := serverName.Load().(string); got != "" {
		t.Fatalf("unexpected SNI without override: %q", got)
	}
	if obs.HTTP == nil || obs.HTTP.Status != http.StatusOK || requests.Load() != 1 {
		t.Fatalf("HTTP evidence = %+v, requests = %d", obs.HTTP, requests.Load())
	}

	e.SPIFFEID = "spiffe://prod.example.org/ns/payments/sa/wrong"
	obs = observe(t, e)
	if obs.Error == nil || obs.Error.Stage != StageIdentity || obs.Error.Kind != KindSPIFFEIdentity ||
		obs.TLS == nil || obs.TLS.SPIFFEIdentity == nil || obs.TLS.SPIFFEIdentity.Matched ||
		obs.HTTP != nil || requests.Load() != 1 {
		t.Fatalf("mismatched SPIFFE identity was not stopped before HTTP: %+v, requests=%d", obs, requests.Load())
	}
}

func TestRunSPIFFEServerNameOverrideUsesStandardDNSVerification(t *testing.T) {
	l := newLab(t)
	const identity = "spiffe://prod.example.org/ns/payments/sa/checkout"
	const serverName = "sni.example.org"
	leaf := issueSVID(t, l.ca, identity, []string{serverName}, x509ServerAuth)
	var receivedSNI atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{leaf.TLS},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			receivedSNI.Store(hello.ServerName)
			return nil, nil
		},
	}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	e := l.endpoint(t, server.Listener.Addr().String())
	e.HTTP = nil
	e.ServerName = serverName
	e.SPIFFEID = identity
	obs := observe(t, e)
	if obs.Error != nil || obs.TLS == nil || obs.TLS.SPIFFEIdentity == nil ||
		!obs.TLS.SPIFFEIdentity.Matched {
		t.Fatalf("SNI override observation = %+v", obs)
	}
	if got, _ := receivedSNI.Load().(string); got != serverName {
		t.Fatalf("SNI = %q, want %q", got, serverName)
	}

	e.ServerName = "wrong.example.org"
	obs = observe(t, e)
	wantFailure(t, obs, StageHandshake, KindHostnameMismatch)
}

func TestRunSPIFFEStillRejectsUntrustedChains(t *testing.T) {
	l := newLab(t)
	rogueCA := testpki.NewCA(t, "untrusted SPIFFE CA")
	leaf := issueSVID(t, rogueCA, "spiffe://prod.example.org/ns/payments/sa/checkout", nil, x509ServerAuth)
	e := l.endpoint(t, l.serve(t, leaf, nil))
	e.ServerName = ""
	e.SPIFFEID = "spiffe://prod.example.org/ns/payments/sa/checkout"
	obs := observe(t, e)
	wantFailure(t, obs, StageHandshake, KindUnknownAuthority)
	if len(obs.Error.UnverifiedCertificates) != 1 {
		t.Fatalf("unverified chain diagnostics = %+v", obs.Error.UnverifiedCertificates)
	}
}

func TestRunSPIFFEStillChecksCertificateValidity(t *testing.T) {
	l := newLab(t)
	uri, err := url.Parse("spiffe://prod.example.org/ns/payments/sa/checkout")
	if err != nil {
		t.Fatal(err)
	}
	leaf := l.ca.Issue(testpki.Options{
		CommonName: "expired SPIFFE SVID", URIs: []*url.URL{uri}, Usage: x509.ExtKeyUsageServerAuth,
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	})
	e := l.endpoint(t, l.serve(t, leaf, nil))
	e.ServerName = ""
	e.SPIFFEID = uri.String()
	wantFailure(t, observe(t, e), StageHandshake, KindCertificateExpired)
}

func issueSVID(t *testing.T, ca *testpki.CA, identity string, dnsNames []string, usage x509.ExtKeyUsage) *testpki.Leaf {
	t.Helper()
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	return ca.Issue(testpki.Options{
		CommonName: "SPIFFE SVID", DNSNames: dnsNames, URIs: []*url.URL{uri}, Usage: usage,
	})
}

const (
	x509ServerAuth = x509.ExtKeyUsageServerAuth
	x509ClientAuth = x509.ExtKeyUsageClientAuth
)
