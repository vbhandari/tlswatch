package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validProfile = `
version: 1
endpoints:
  - name: lab-https
    address: localhost:8443
    server_name: localhost
    timeout: 3s
    alpn: [h2, http/1.1]
    resume_sessions: true
    trust:
      ca_file: certs/ca.pem
    client_certificate:
      cert_file: certs/client.pem
      key_file: certs/client-key.pem
    http:
      path: /healthz
      expect_status: 200
    policy:
      min_tls_version: "1.2"
      min_remaining_validity: 720h
      allowed_public_key_algorithms: [ECDSA, RSA]
      min_rsa_bits: 3072
      require_sent_intermediates: true
      pinned_spki_sha256: ["0000000000000000000000000000000000000000000000000000000000000000"]
      expected_alpn: h2
      allowed_cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384]
      require_forward_secrecy: true
      max_handshake_duration: 150ms
  - name: minimal
    address: 192.0.2.10:443
    server_name: service.internal
    trust:
      ca_file: /etc/tlswatch/roots.pem
`

func TestParseValidProfile(t *testing.T) {
	base := filepath.Join("profiles", "lab")
	file, err := Parse([]byte(validProfile), base)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(file.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2", len(file.Endpoints))
	}
	lab := file.Endpoints[0]
	if lab.Timeout.Duration != 3*time.Second || len(lab.ALPN) != 2 || lab.ALPN[0] != "h2" || !lab.ResumeSessions {
		t.Errorf("timeout = %s, alpn = %v", lab.Timeout, lab.ALPN)
	}
	if want := filepath.Join(base, "certs", "ca.pem"); lab.Trust.CAFile != want {
		t.Errorf("ca_file = %q, want %q", lab.Trust.CAFile, want)
	}
	if want := filepath.Join(base, "certs", "client-key.pem"); lab.ClientCertificate.KeyFile != want {
		t.Errorf("key_file = %q, want %q", lab.ClientCertificate.KeyFile, want)
	}
	if lab.HTTP.Path != "/healthz" || lab.HTTP.ExpectStatus != 200 {
		t.Errorf("http = %+v", lab.HTTP)
	}
	if lab.Policy.MinTLSVersion != TLS12 || lab.Policy.MinRemainingValidity.Duration != 720*time.Hour ||
		len(lab.Policy.AllowedPublicKeyAlgorithms) != 2 || lab.Policy.MinRSABits != 3072 ||
		!lab.Policy.RequireSentIntermediates || len(lab.Policy.PinnedSPKISHA256) != 1 ||
		lab.Policy.ExpectedALPN != "h2" || len(lab.Policy.AllowedCipherSuites) != 2 ||
		!lab.Policy.RequireForwardSecrecy || lab.Policy.MaxHandshakeDuration.Duration != 150*time.Millisecond {
		t.Errorf("policy = %+v", lab.Policy)
	}

	minimal := file.Endpoints[1]
	if minimal.Timeout.Duration != DefaultTimeout {
		t.Errorf("default timeout = %s", minimal.Timeout)
	}
	if minimal.Policy.MinTLSVersion != TLS13 {
		t.Errorf("default min_tls_version = %q", minimal.Policy.MinTLSVersion)
	}
	if minimal.ResumeSessions || minimal.ALPN != nil || minimal.Policy.MinRemainingValidity.IsSet() || minimal.Policy.AllowedPublicKeyAlgorithms != nil ||
		minimal.Policy.MinRSABits != 0 || minimal.Policy.PinnedSPKISHA256 != nil || minimal.HTTP != nil || minimal.ClientCertificate != nil {
		t.Errorf("optional fields unexpectedly set: %+v", minimal)
	}
}

func TestParseSPIFFEIdentityModes(t *testing.T) {
	tests := []struct {
		name        string
		fields      string
		wantID      string
		wantDomain  string
		wantSNIName string
	}{
		{
			name:   "exact ID without SNI",
			fields: "    spiffe_id: spiffe://prod.example.org/ns/payments/sa/checkout\n",
			wantID: "spiffe://prod.example.org/ns/payments/sa/checkout",
		},
		{
			name:       "trust domain with DNS-verified SNI override",
			fields:     "    server_name: sni.example.org\n    spiffe_trust_domain: prod.example.org\n",
			wantDomain: "prod.example.org", wantSNIName: "sni.example.org",
		},
		{
			name:       "underscore trust domain and uppercase DNS SNI",
			fields:     "    server_name: SNI.Example.org\n    spiffe_trust_domain: prod_cluster.example.org\n",
			wantDomain: "prod_cluster.example.org", wantSNIName: "SNI.Example.org",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := "version: 1\nendpoints:\n  - name: spiffe\n    address: 127.0.0.1:443\n    trust: {ca_file: ca.pem}\n" + tt.fields
			file, err := Parse([]byte(raw), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			endpoint := file.Endpoints[0]
			if endpoint.SPIFFEID != tt.wantID || endpoint.SPIFFETrustDomain != tt.wantDomain ||
				endpoint.ServerName != tt.wantSNIName {
				t.Fatalf("SPIFFE endpoint = %+v", endpoint)
			}
		})
	}
}

func TestLoadSPIFFELabExample(t *testing.T) {
	file, err := Load(filepath.Join("..", "..", "examples", "spiffe.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Endpoints) != 1 || file.Endpoints[0].SPIFFEID != "spiffe://lab.test/ns/tlswatch/sa/server" ||
		file.Endpoints[0].ServerName != "" || file.Endpoints[0].ClientCertificate == nil {
		t.Fatalf("SPIFFE lab example = %+v", file.Endpoints)
	}
}

func TestLabExampleProfileIncludesM11Policy(t *testing.T) {
	file, err := Load(filepath.Join("..", "..", "examples", "lab.yaml"))
	if err != nil {
		t.Fatalf("Load lab example: %v", err)
	}
	if len(file.Endpoints) != 1 {
		t.Fatalf("lab example endpoints = %d, want 1", len(file.Endpoints))
	}
	e := file.Endpoints[0]
	if len(e.ALPN) != 1 || e.ALPN[0] != "http/1.1" ||
		e.Policy.ExpectedALPN != "http/1.1" ||
		len(e.Policy.AllowedCipherSuites) == 0 ||
		!e.Policy.RequireForwardSecrecy ||
		!e.Policy.MaxHandshakeDuration.IsSet() {
		t.Fatalf("lab example M11 settings = endpoint %+v", e)
	}
}

func TestParseRejectsInvalidProfiles(t *testing.T) {
	endpoint := func(extra string) string {
		return "version: 1\nendpoints:\n  - name: lab\n    address: localhost:8443\n    server_name: localhost\n    trust: {ca_file: ca.pem}\n" + extra
	}
	tests := []struct {
		name, yaml, want string
	}{
		{"empty", "", "profile is empty"},
		{"unknown top-level field", "version: 1\nendpoint: []\n", "field endpoint not found"},
		{"unknown nested field", endpoint("    policy: {min_tls: \"1.3\"}\n"), "field min_tls not found"},
		{"duplicate key", "version: 1\nversion: 1\nendpoints: []\n", "already defined"},
		{"multiple documents", endpoint("---\nversion: 1\n"), "exactly one YAML document"},
		{"wrong version", "version: 2\nendpoints: []\n", "version: must be 1"},
		{"quoted version", "version: \"1\"\nendpoints: []\n", "cannot unmarshal"},
		{"no endpoints", "version: 1\nendpoints: []\n", "at least one endpoint"},
		{"bare integer timeout", endpoint("    timeout: 5\n"), "duration must be a string"},
		{"bad duration", endpoint("    timeout: soon\n"), "invalid duration"},
		{"timeout too long", endpoint("    timeout: 1h\n"), "timeout: must be greater than 0"},
		{"zero timeout", endpoint("    timeout: 0s\n"), "timeout: must be greater than 0"},
		{"unsupported tls version", endpoint("    policy: {min_tls_version: \"1.1\"}\n"), "min_tls_version"},
		{"negative validity", endpoint("    policy: {min_remaining_validity: -1h}\n"), "must not be negative"},
		{"unknown revocation mode", endpoint("    revocation: {mode: automatic}\n"), "revocation.mode"},
		{"negative OCSP validity", endpoint("    policy: {min_ocsp_remaining_validity: -1h}\n"), "min_ocsp_remaining_validity"},
		{"negative SCT count", endpoint("    policy: {min_sct_count: -1}\n"), "min_sct_count"},
		{"excessive SCT count", endpoint("    policy: {min_sct_count: 1001}\n"), "min_sct_count"},
		{"empty algorithm list", endpoint("    policy: {allowed_public_key_algorithms: []}\n"), "must not be empty"},
		{"unknown algorithm", endpoint("    policy: {allowed_public_key_algorithms: [DSA]}\n"), "\"DSA\" must be"},
		{"lowercase algorithm", endpoint("    policy: {allowed_public_key_algorithms: [rsa]}\n"), "\"rsa\" must be"},
		{"missing DNS identity", "version: 1\nendpoints:\n  - name: lab\n    address: localhost:443\n    trust: {ca_file: ca.pem}\n", "server_name: is required"},
		{"invalid SPIFFE ID", endpoint("    spiffe_id: spiffe://example.org/a/../b\n"), "spiffe_id"},
		{"both SPIFFE selectors", endpoint("    spiffe_id: spiffe://example.org/a\n    spiffe_trust_domain: example.org\n"), "mutually exclusive"},
		{"invalid SPIFFE trust domain", endpoint("    spiffe_trust_domain: Upper.example\n"), "spiffe_trust_domain"},
		{"IP SNI override", strings.Replace(endpoint("    spiffe_id: spiffe://example.org/a\n"), "server_name: localhost", "server_name: 127.0.0.1", 1), "SNI override must be a DNS name"},
		{"duplicate algorithm", endpoint("    policy: {allowed_public_key_algorithms: [RSA, RSA]}\n"), "more than once"},
		{"weak rsa floor", endpoint("    policy: {min_rsa_bits: 1024}\n"), "min_rsa_bits: must be from 2048"},
		{"empty ALPN", endpoint("    alpn: []\n"), "alpn: must list"},
		{"duplicate ALPN", endpoint("    alpn: [h2, h2]\n"), "protocol \"h2\" is listed more than once"},
		{"expected ALPN not offered", endpoint("    policy: {expected_alpn: h2}\n"), "must be included in endpoint alpn"},
		{"empty cipher suite list", endpoint("    policy: {allowed_cipher_suites: []}\n"), "must list from 1 to"},
		{"unknown cipher suite", endpoint("    policy: {allowed_cipher_suites: [NOT_A_SUITE]}\n"), "not a recognized TLS cipher suite"},
		{"duplicate cipher suite", endpoint("    policy: {allowed_cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256]}\n"), "more than once"},
		{"zero max handshake", endpoint("    policy: {max_handshake_duration: 0s}\n"), "max_handshake_duration: must be greater than 0"},
		{"max handshake too long", endpoint("    policy: {max_handshake_duration: 3m}\n"), "max_handshake_duration: must be greater than 0"},
		{"empty pins", endpoint("    policy: {pinned_spki_sha256: []}\n"), "from 1 to 16 pins"},
		{"uppercase pin", endpoint("    policy: {pinned_spki_sha256: [\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"]}\n"), "64 lowercase hex"},
		{"short pin", endpoint("    policy: {pinned_spki_sha256: [abc]}\n"), "64 lowercase hex"},
		{"relative http path", endpoint("    http: {path: healthz, expect_status: 200}\n"), "http.path"},
		{"absolute http url", endpoint("    http: {path: \"https://other/\", expect_status: 200}\n"), "http.path"},
		{"missing expect_status", endpoint("    http: {path: /}\n"), "expect_status"},
		{"half client certificate", endpoint("    client_certificate: {cert_file: c.pem}\n"), "both required"},
		{"system trust store", strings.Replace(endpoint(""), "{ca_file: ca.pem}", "{system_roots: true}", 1), "field system_roots not found"},
		{"empty ca_file", strings.Replace(endpoint(""), "{ca_file: ca.pem}", "{ca_file: \"\"}", 1), "trust.ca_file: is required"},
		{"no trust", strings.Replace(endpoint(""), "    trust: {ca_file: ca.pem}\n", "", 1), "trust.ca_file: is required"},
		{"missing port", strings.Replace(endpoint(""), "localhost:8443", "localhost", 1), "address: must be host:port"},
		{"bad port", strings.Replace(endpoint(""), "localhost:8443", "localhost:99999", 1), "port must be"},
		{"missing server_name", strings.Replace(endpoint(""), "    server_name: localhost\n", "", 1), "server_name: is required"},
		{"bad name", strings.Replace(endpoint(""), "name: lab", "name: Lab Server", 1), "name: must match"},
		{"duplicate name", "version: 1\nendpoints:\n" + strings.Repeat("  - {name: lab, address: \"h:1\", server_name: h, trust: {ca_file: ca.pem}}\n", 2), "duplicates endpoints[0]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), ".")
			if err == nil {
				t.Fatalf("Parse succeeded, want error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseM13Settings(t *testing.T) {
	input := "version: 1\nendpoints:\n  - name: lab\n    address: 127.0.0.1:443\n    server_name: localhost\n    trust: {ca_file: ca.pem}\n    revocation: {mode: ocsp}\n    policy: {require_ocsp_staple: true, min_ocsp_remaining_validity: 30m, forbid_revoked_status: true, min_sct_count: 2}\n"
	file, err := Parse([]byte(input), ".")
	if err != nil {
		t.Fatal(err)
	}
	e := file.Endpoints[0]
	if e.Revocation.Mode != "ocsp" || !e.Policy.RequireOCSPStaple || e.Policy.MinOCSPRemainingValidity.Duration != 30*time.Minute ||
		!e.Policy.ForbidRevokedStatus || e.Policy.MinSCTCount != 2 {
		t.Fatalf("M13 settings = %+v", e)
	}
}

func TestParseM14Settings(t *testing.T) {
	tests := []struct {
		name    string
		fields  string
		wantErr string
	}{
		{"resolve all", "    resolve: all\n", ""},
		{"SMTP", "    starttls: smtp\n", ""},
		{"PostgreSQL", "    starttls: postgres\n", ""},
		{"IMAP", "    starttls: imap\n", ""},
		{"unknown resolver mode", "    resolve: first\n", "resolve: must be all"},
		{"literal IP with resolve all", "    resolve: all\n", "requires a DNS hostname"},
		{"unknown protocol", "    starttls: mysql\n", "starttls: must be"},
		{"HTTP with STARTTLS", "    starttls: smtp\n    http: {path: /, expect_status: 200}\n", "cannot be combined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			address := "replicas.example:443"
			if strings.Contains(tt.name, "literal IP") {
				address = "127.0.0.1:443"
			}
			input := "version: 1\nendpoints:\n  - name: lab\n    address: " + address + "\n    server_name: localhost\n    trust: {ca_file: ca.pem}\n" + tt.fields
			_, err := Parse([]byte(input), ".")
			if tt.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("Parse error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseReportsEveryEndpointError(t *testing.T) {
	doc := "version: 1\nendpoints:\n  - {name: a, address: bad, server_name: a, trust: {ca_file: ca.pem}}\n  - {name: b, address: \"b:1\", trust: {}}\n"
	_, err := Parse([]byte(doc), ".")
	if err == nil {
		t.Fatal("Parse succeeded")
	}
	for _, want := range []string{"endpoints[0] (a): address", "endpoints[1] (b): server_name"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
}

func TestLoadResolvesRelativeToProfileAndLimitsSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.yaml")
	if err := os.WriteFile(path, []byte(validProfile), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := filepath.Join(dir, "certs", "ca.pem"); file.Endpoints[0].Trust.CAFile != want {
		t.Errorf("ca_file = %q, want %q", file.Endpoints[0].Trust.CAFile, want)
	}

	large := filepath.Join(dir, "large.yaml")
	if err := os.WriteFile(large, make([]byte, MaxFileSize+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(large); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Load(large) error = %v", err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load(missing) error = %v", err)
	}
}
