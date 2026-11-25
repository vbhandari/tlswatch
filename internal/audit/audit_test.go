package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

func testEndpoint(t *testing.T, ca *testpki.CA, address string) profile.Endpoint {
	t.Helper()
	return profile.Endpoint{
		Name:       "lab",
		Address:    address,
		ServerName: "localhost",
		Timeout:    profile.NewDuration(3 * time.Second),
		Trust: profile.Trust{
			CAFile: testpki.WriteFile(t, t.TempDir(), "ca.pem", ca.CertPEM),
		},
		Policy: profile.Policy{MinTLSVersion: profile.TLS13},
	}
}

func startServer(t *testing.T, ca *testpki.CA, mutate func(*tls.Config)) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.Localhost(time.Time{}).TLS},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	if mutate != nil {
		mutate(server.TLS)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func finding(t *testing.T, report Report, rule string) Finding {
	t.Helper()
	for _, finding := range report.Findings {
		if finding.Rule == rule {
			return finding
		}
	}
	t.Fatalf("finding %q is missing: %+v", rule, report.Findings)
	return Finding{}
}

func TestValidateTargetRequiresLiteralLoopbackIP(t *testing.T) {
	tests := []struct {
		address string
		wantErr bool
	}{
		{"127.0.0.1:443", false},
		{"[::1]:443", false},
		{"localhost:443", true},
		{"example.com:443", true},
		{"192.0.2.1:443", true},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			err := ValidateTarget(profile.Endpoint{Address: tt.address})
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateTarget(%q) error = %v, wantErr %t", tt.address, err, tt.wantErr)
			}
		})
	}
}

func TestValidateTargetRejectsUnsupportedSPIFFEAndSTARTTLS(t *testing.T) {
	tests := []struct {
		name     string
		endpoint profile.Endpoint
	}{
		{"SPIFFE ID", profile.Endpoint{Address: "127.0.0.1:443", SPIFFEID: "spiffe://example.org/workload"}},
		{"SPIFFE trust domain", profile.Endpoint{Address: "127.0.0.1:443", SPIFFETrustDomain: "example.org"}},
		{"STARTTLS", profile.Endpoint{Address: "127.0.0.1:443", StartTLS: "smtp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateTarget(tt.endpoint); err == nil {
				t.Fatal("ValidateTarget unexpectedly accepted an unsupported target")
			}
		})
	}
}

func TestSendsSNIOnlyForDNSNames(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		want  bool
	}{
		{"empty", "", false},
		{"DNS", "localhost", true},
		{"IPv4", "127.0.0.1", false},
		{"IPv6", "::1", false},
	} {
		if got := sendsSNI(tt.value); got != tt.want {
			t.Errorf("%s sendsSNI(%q) = %t, want %t", tt.name, tt.value, got, tt.want)
		}
	}
}

func TestRunDetectsTLSBelowConfiguredMinimum(t *testing.T) {
	ca := testpki.NewCA(t, "audit floor CA")
	address := startServer(t, ca, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS13
	})
	result, err := Run(context.Background(), testEndpoint(t, ca, address))
	if err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != SchemaVersion || result.DurationMS < 0 {
		t.Fatalf("report metadata = %+v", result)
	}
	if baseline := finding(t, result, "baseline"); baseline.Status != StatusPass {
		t.Fatalf("baseline = %+v", baseline)
	}
	if floor := finding(t, result, "reject_below_min_tls_version"); floor.Status != StatusPass {
		t.Fatalf("protocol floor = %+v; report %+v", floor, result)
	}
}

func TestRunFailsWhenServerAcceptsTLSBelowConfiguredMinimum(t *testing.T) {
	ca := testpki.NewCA(t, "audit accepted-floor CA")
	address := startServer(t, ca, nil)
	result, err := Run(context.Background(), testEndpoint(t, ca, address))
	if err != nil {
		t.Fatal(err)
	}
	floor := finding(t, result, "reject_below_min_tls_version")
	if floor.Status != StatusFail || len(floor.Probes) != 1 || floor.Probes[0].Version != profile.TLS12 {
		t.Fatalf("accepted protocol floor = %+v; report %+v", floor, result)
	}
}

func TestRunDetectsAcceptedWeakTLS12Cipher(t *testing.T) {
	ca := testpki.NewCA(t, "audit cipher CA")
	address := startServer(t, ca, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
		config.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	})
	endpoint := testEndpoint(t, ca, address)
	endpoint.Policy.MinTLSVersion = profile.TLS12
	result, err := Run(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	weak := finding(t, result, "reject_weak_tls12_ciphers")
	if weak.Status != StatusFail || len(weak.Probes) != 1 ||
		weak.Probes[0].CipherSuite != tls.CipherSuiteName(tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA) {
		t.Fatalf("weak cipher evidence = %+v; report %+v", weak, result)
	}
}

func TestRunCapturesCertificateWhenServerAcceptsMissingSNI(t *testing.T) {
	ca := testpki.NewCA(t, "audit SNI CA")
	address := startServer(t, ca, nil)
	result, err := Run(context.Background(), testEndpoint(t, ca, address))
	if err != nil {
		t.Fatal(err)
	}
	sni := finding(t, result, "require_strict_sni")
	if sni.Status != StatusFail || len(sni.Probes) != 2 {
		t.Fatalf("SNI finding = %+v", sni)
	}
	for _, probe := range sni.Probes {
		if probe.Status != StatusFail || probe.PeerCertificateSHA256 == "" {
			t.Errorf("missing-SNI probe did not retain presented certificate evidence: %+v", probe)
		}
	}
}

func TestSNIFindingOnlyPassesOnExplicitServerRejection(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: unrecognized name")}
	tests := []struct {
		name        string
		noSNI       ProbeEvidence
		noSNIError  error
		canary      ProbeEvidence
		canaryError error
		want        Status
	}{
		{
			name:        "both rejected",
			noSNIError:  alert,
			canaryError: alert,
			want:        StatusPass,
		},
		{
			name:        "certificate sent before verification error",
			noSNI:       ProbeEvidence{PeerCertificateSHA256: "leaf"},
			noSNIError:  errors.New("certificate name mismatch"),
			canaryError: alert,
			want:        StatusFail,
		},
		{
			name:        "unrelated failures",
			noSNIError:  errors.New("connection reset"),
			canaryError: errors.New("connection reset"),
			want:        StatusInconclusive,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sniFinding(tt.noSNI, tt.noSNIError, tt.canary, tt.canaryError)
			if got.Status != tt.want {
				t.Fatalf("SNI status = %s, want %s (%+v)", got.Status, tt.want, got)
			}
		})
	}
}

func TestRunObservesTLS13ResumptionWhenHTTPIsConfigured(t *testing.T) {
	ca := testpki.NewCA(t, "audit resumption CA")
	address := startServer(t, ca, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS13
	})
	endpoint := testEndpoint(t, ca, address)
	endpoint.HTTP = &profile.HTTP{Path: "/", ExpectStatus: http.StatusNoContent}
	result, err := Run(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if result.Resumption == nil || result.Resumption.Status != StatusObserved ||
		result.Resumption.DidResume == nil || !*result.Resumption.DidResume {
		t.Fatalf("resumption = %+v; report %+v", result.Resumption, result)
	}
}

func TestResumptionAuditDoesNotFetchRevocationURLs(t *testing.T) {
	var requests atomic.Int32
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer responder.Close()
	ca := testpki.NewCA(t, "audit revocation CA")
	leaf := ca.Issue(testpki.Options{
		DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
		OCSPServers: []string{responder.URL},
	})
	address := startServer(t, ca, func(config *tls.Config) { config.Certificates = []tls.Certificate{leaf.TLS} })
	endpoint := testEndpoint(t, ca, address)
	endpoint.HTTP = &profile.HTTP{Path: "/", ExpectStatus: http.StatusNoContent}
	endpoint.Revocation.Mode = "ocsp"
	result := observeResumption(context.Background(), endpoint)
	if result.Status != StatusObserved || requests.Load() != 0 {
		t.Fatalf("resumption = %+v, revocation requests = %d", result, requests.Load())
	}
}

func TestRunSkipsHTTPResumptionProbeWhenProfileCannotOfferHTTP11(t *testing.T) {
	ca := testpki.NewCA(t, "audit ALPN CA")
	address := startServer(t, ca, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS13
		config.NextProtos = []string{"h2"}
	})
	endpoint := testEndpoint(t, ca, address)
	endpoint.ALPN = []string{"h2"}
	endpoint.HTTP = &profile.HTTP{Path: "/", ExpectStatus: http.StatusNoContent}
	result, err := Run(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if result.Resumption == nil || result.Resumption.Status != StatusSkipped {
		t.Fatalf("resumption = %+v; report %+v", result.Resumption, result)
	}
	if baseline := finding(t, result, "baseline"); baseline.Probes[0].Version != profile.TLS13 {
		t.Fatalf("baseline with configured ALPN = %+v", baseline)
	}
}

func TestRunReportsServerWithDisabledSessionTickets(t *testing.T) {
	ca := testpki.NewCA(t, "audit disabled-ticket CA")
	address := startServer(t, ca, func(config *tls.Config) {
		config.MinVersion = tls.VersionTLS13
		config.SessionTicketsDisabled = true
	})
	endpoint := testEndpoint(t, ca, address)
	endpoint.HTTP = &profile.HTTP{Path: "/", ExpectStatus: http.StatusNoContent}
	result, err := Run(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if result.Resumption == nil || result.Resumption.Status != StatusObserved ||
		result.Resumption.DidResume == nil || *result.Resumption.DidResume {
		t.Fatalf("disabled-ticket evidence = %+v; report %+v", result.Resumption, result)
	}
}

func TestRunStopsIfBaselineCannotVerifyTarget(t *testing.T) {
	ca := testpki.NewCA(t, "audit baseline CA")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := Run(context.Background(), testEndpoint(t, ca, address))
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != DecisionInconclusive ||
		finding(t, result, "baseline").Status != StatusInconclusive ||
		finding(t, result, "reject_below_min_tls_version").Status != StatusInconclusive {
		t.Fatalf("unreachable baseline report = %+v", result)
	}
}

func TestReportWriteFileProducesJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.json")
	report := Report{SchemaVersion: SchemaVersion, Findings: []Finding{}}
	if err := report.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != SchemaVersion || decoded.Findings == nil {
		t.Fatalf("decoded report = %+v", decoded)
	}
}
