// Package profile loads and validates strict TLS Watch endpoint profiles.
//
// A profile describes what to connect to and which trust material to use. It
// also carries the policy thresholds that are later applied to observations;
// loading a profile never opens a network connection.
package profile

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/spiffe"
	"go.yaml.in/yaml/v3"
)

// SchemaVersion is the only profile format version this build accepts.
const SchemaVersion = 1

const (
	MaxFileSize    = 1 << 20
	MaxEndpoints   = 256
	DefaultTimeout = 10 * time.Second
	MaxTimeout     = 2 * time.Minute
)

// TLS versions that a policy may require.
const (
	TLS12 = "1.2"
	TLS13 = "1.3"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// File is a complete, validated profile document.
type File struct {
	Version   int        `yaml:"version"`
	Endpoints []Endpoint `yaml:"endpoints"`
}

// Endpoint is one target to observe and evaluate.
type Endpoint struct {
	Name              string             `yaml:"name"`
	Address           string             `yaml:"address"`
	ServerName        string             `yaml:"server_name"`
	SPIFFEID          string             `yaml:"spiffe_id"`
	SPIFFETrustDomain string             `yaml:"spiffe_trust_domain"`
	Resolve           string             `yaml:"resolve"`
	StartTLS          string             `yaml:"starttls"`
	Timeout           Duration           `yaml:"timeout"`
	ALPN              []string           `yaml:"alpn"`
	ResumeSessions    bool               `yaml:"resume_sessions"`
	KeyExchange       string             `yaml:"key_exchange"`
	Revocation        Revocation         `yaml:"revocation"`
	Trust             Trust              `yaml:"trust"`
	ClientCertificate *ClientCertificate `yaml:"client_certificate"`
	HTTP              *HTTP              `yaml:"http"`
	Policy            Policy             `yaml:"policy"`
}

// Revocation selects passive inspection or an explicitly enabled local lookup.
type Revocation struct {
	Mode string `yaml:"mode"`
}

// Trust names the explicit PEM roots used to verify the server. A CA file is
// required; the operating system trust store is deliberately not an option.
type Trust struct {
	CAFile string `yaml:"ca_file"`
}

// ClientCertificate is an optional mTLS credential presented by the checker.
type ClientCertificate struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// HTTP enables one HTTPS GET request after a successful handshake.
type HTTP struct {
	Path         string `yaml:"path"`
	ExpectStatus int    `yaml:"expect_status"`
}

// Policy holds thresholds that are evaluated separately from observation.
type Policy struct {
	MinTLSVersion        string   `yaml:"min_tls_version"`
	MinRemainingValidity Duration `yaml:"min_remaining_validity"`

	// The following rules apply only when configured.
	AllowedPublicKeyAlgorithms []string `yaml:"allowed_public_key_algorithms"`
	MinRSABits                 int      `yaml:"min_rsa_bits"`
	RequireSentIntermediates   bool     `yaml:"require_sent_intermediates"`
	PinnedSPKISHA256           []string `yaml:"pinned_spki_sha256"`
	ExpectedALPN               string   `yaml:"expected_alpn"`
	AllowedCipherSuites        []string `yaml:"allowed_cipher_suites"`
	RequireForwardSecrecy      bool     `yaml:"require_forward_secrecy"`
	MaxHandshakeDuration       Duration `yaml:"max_handshake_duration"`
	RequireOCSPStaple          bool     `yaml:"require_ocsp_staple"`
	MinOCSPRemainingValidity   Duration `yaml:"min_ocsp_remaining_validity"`
	ForbidRevokedStatus        bool     `yaml:"forbid_revoked_status"`
	MinSCTCount                int      `yaml:"min_sct_count"`
	RequirePQKeyExchange       bool     `yaml:"require_pq_key_exchange"`
	MaxChainBytes              *int     `yaml:"max_chain_bytes"`
}

// Public key algorithm names as reported by crypto/x509.
const (
	KeyRSA     = "RSA"
	KeyECDSA   = "ECDSA"
	KeyEd25519 = "Ed25519"
)

const (
	MinRSABitsFloor   = 2048
	MinRSABitsCeiling = 16384
	MaxSPKIPins       = 16
	MaxALPNProtocols  = 16
	MaxCipherSuites   = 64
)

var spkiPinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var cipherSuiteNames = supportedCipherSuiteNames()

func supportedCipherSuiteNames() map[string]bool {
	names := make(map[string]bool)
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		names[suite.Name] = true
	}
	return names
}

// Duration accepts only Go duration strings such as "10s". Bare integers are
// rejected so "timeout: 5" cannot silently mean five nanoseconds.
type Duration struct {
	time.Duration
	set bool
}

// IsSet reports whether the field was present in the document.
func (d Duration) IsSet() bool { return d.set }

// NewDuration returns a Duration that reports itself as set.
func NewDuration(v time.Duration) Duration { return Duration{Duration: v, set: true} }

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("line %d: duration must be a string such as \"10s\"", node.Line)
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	*d = NewDuration(parsed)
	return nil
}

// Load reads, strictly decodes, and validates a profile file. Relative file
// references are resolved against the profile's own directory.
func Load(path string) (*File, error) {
	data, err := readLimited(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, filepath.Dir(path))
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open profile: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("profile exceeds %d bytes", MaxFileSize)
	}
	return data, nil
}

// Parse strictly decodes and validates profile data; baseDir anchors relative
// file references.
func Parse(data []byte, baseDir string) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var file File
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("profile is empty")
		}
		return nil, fmt.Errorf("decode profile: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("profile must contain exactly one YAML document")
	}
	if err := file.validate(baseDir); err != nil {
		return nil, err
	}
	return &file, nil
}

func (f *File) validate(baseDir string) error {
	if f.Version != SchemaVersion {
		return fmt.Errorf("version: must be %d, got %d", SchemaVersion, f.Version)
	}
	if len(f.Endpoints) == 0 {
		return errors.New("endpoints: at least one endpoint is required")
	}
	if len(f.Endpoints) > MaxEndpoints {
		return fmt.Errorf("endpoints: at most %d endpoints are allowed", MaxEndpoints)
	}
	var errs []error
	seen := make(map[string]int)
	for i := range f.Endpoints {
		e := &f.Endpoints[i]
		label := fmt.Sprintf("endpoints[%d]", i)
		if e.Name != "" {
			label = fmt.Sprintf("endpoints[%d] (%s)", i, e.Name)
		}
		for _, err := range e.validate(baseDir) {
			errs = append(errs, fmt.Errorf("%s: %w", label, err))
		}
		if e.Name == "" {
			continue
		}
		if first, ok := seen[e.Name]; ok {
			errs = append(errs, fmt.Errorf("%s: name: duplicates endpoints[%d]", label, first))
		} else {
			seen[e.Name] = i
		}
	}
	return errors.Join(errs...)
}

func (e *Endpoint) validate(baseDir string) []error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if !namePattern.MatchString(e.Name) {
		add("name: must match %s", namePattern)
	}
	if host, port, err := net.SplitHostPort(e.Address); err != nil {
		add("address: must be host:port: %v", err)
	} else if host == "" {
		add("address: host must not be empty")
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		add("address: port must be a number from 1 to 65535")
	}
	if e.Resolve != "" && e.Resolve != "all" {
		add("resolve: must be all when set")
	}
	if e.Resolve == "all" {
		host, _, err := net.SplitHostPort(e.Address)
		if err == nil && net.ParseIP(host) != nil {
			add("resolve: all requires a DNS hostname address")
		}
	}
	switch e.StartTLS {
	case "", "postgres", "smtp", "imap":
	default:
		add("starttls: must be postgres, smtp, or imap")
	}
	switch e.KeyExchange {
	case "", "classical", "pq_preferred":
	default:
		add("key_exchange: must be classical or pq_preferred")
	}
	if e.KeyExchange == "classical" && e.Policy.RequirePQKeyExchange {
		add("key_exchange: classical conflicts with policy.require_pq_key_exchange")
	}
	if e.Policy.MaxChainBytes != nil && (*e.Policy.MaxChainBytes < 1 || *e.Policy.MaxChainBytes > 1<<30) {
		add("policy.max_chain_bytes: must be from 1 to 1073741824")
	}
	hasSPIFFEID := e.SPIFFEID != ""
	hasSPIFFETrustDomain := e.SPIFFETrustDomain != ""
	if hasSPIFFEID && hasSPIFFETrustDomain {
		add("spiffe_id and spiffe_trust_domain are mutually exclusive")
	}
	if hasSPIFFEID {
		if err := spiffe.ValidateID(e.SPIFFEID); err != nil {
			add("spiffe_id: %v", err)
		}
	}
	if hasSPIFFETrustDomain {
		if err := spiffe.ValidateTrustDomain(e.SPIFFETrustDomain); err != nil {
			add("spiffe_trust_domain: %v", err)
		}
	}
	if !hasSPIFFEID && !hasSPIFFETrustDomain {
		if e.ServerName == "" {
			add("server_name: is required unless spiffe_id or spiffe_trust_domain is configured")
		}
	} else if e.ServerName != "" {
		if net.ParseIP(e.ServerName) != nil {
			add("server_name: SPIFFE SNI override must be a DNS name")
		} else if !validDNSName(e.ServerName) {
			add("server_name: SPIFFE SNI override must be a DNS name")
		}
	}
	if e.ALPN != nil {
		if len(e.ALPN) == 0 || len(e.ALPN) > MaxALPNProtocols {
			add("alpn: must list from 1 to %d protocols when set", MaxALPNProtocols)
		}
		seen := map[string]bool{}
		for _, protocol := range e.ALPN {
			if len(protocol) == 0 || len(protocol) > 255 {
				add("alpn: each protocol must contain from 1 to 255 bytes")
			}
			if seen[protocol] {
				add("alpn: protocol %q is listed more than once", protocol)
			}
			seen[protocol] = true
		}
	}

	if !e.Timeout.IsSet() {
		e.Timeout = NewDuration(DefaultTimeout)
	} else if e.Timeout.Duration <= 0 || e.Timeout.Duration > MaxTimeout {
		add("timeout: must be greater than 0 and at most %s", MaxTimeout)
	}
	switch e.Revocation.Mode {
	case "":
		e.Revocation.Mode = "passive"
	case "passive", "ocsp", "crl":
	default:
		add("revocation.mode: must be passive, ocsp, or crl")
	}

	if e.Trust.CAFile == "" {
		add("trust.ca_file: is required; it names the PEM roots that verify the server")
	} else {
		e.Trust.CAFile = resolve(baseDir, e.Trust.CAFile)
	}

	if c := e.ClientCertificate; c != nil {
		if c.CertFile == "" || c.KeyFile == "" {
			add("client_certificate: cert_file and key_file are both required")
		}
		c.CertFile, c.KeyFile = resolve(baseDir, c.CertFile), resolve(baseDir, c.KeyFile)
	}

	if h := e.HTTP; h != nil {
		if e.StartTLS != "" {
			add("http: cannot be combined with starttls")
		}
		u, err := url.ParseRequestURI(h.Path)
		if err != nil || u.Scheme != "" || u.Host != "" || h.Path[0] != '/' {
			add("http.path: must be an absolute request path such as /healthz")
		}
		if h.ExpectStatus < 100 || h.ExpectStatus > 599 {
			add("http.expect_status: must be from 100 to 599")
		}
	}

	switch e.Policy.MinTLSVersion {
	case "":
		e.Policy.MinTLSVersion = TLS13
	case TLS12, TLS13:
	default:
		add("policy.min_tls_version: must be %q or %q", TLS12, TLS13)
	}
	if e.Policy.MinRemainingValidity.IsSet() && e.Policy.MinRemainingValidity.Duration < 0 {
		add("policy.min_remaining_validity: must not be negative")
	}
	if d := e.Policy.MinOCSPRemainingValidity; d.IsSet() && d.Duration < 0 {
		add("policy.min_ocsp_remaining_validity: must not be negative")
	}
	if e.Policy.MinSCTCount < 0 || e.Policy.MinSCTCount > 1000 {
		add("policy.min_sct_count: must be from 0 to 1000")
	}
	if algs := e.Policy.AllowedPublicKeyAlgorithms; algs != nil {
		if len(algs) == 0 {
			add("policy.allowed_public_key_algorithms: must not be empty when set")
		}
		seenAlg := map[string]bool{}
		for _, a := range algs {
			switch a {
			case KeyRSA, KeyECDSA, KeyEd25519:
			default:
				add("policy.allowed_public_key_algorithms: %q must be %q, %q, or %q", a, KeyRSA, KeyECDSA, KeyEd25519)
			}
			if seenAlg[a] {
				add("policy.allowed_public_key_algorithms: %q is listed more than once", a)
			}
			seenAlg[a] = true
		}
	}
	if b := e.Policy.MinRSABits; b != 0 && (b < MinRSABitsFloor || b > MinRSABitsCeiling) {
		add("policy.min_rsa_bits: must be from %d to %d", MinRSABitsFloor, MinRSABitsCeiling)
	}
	if expected := e.Policy.ExpectedALPN; expected != "" {
		if len(expected) > 255 {
			add("policy.expected_alpn: must contain at most 255 bytes")
		}
		if !slices.Contains(e.ALPN, expected) {
			add("policy.expected_alpn: %q must be included in endpoint alpn", expected)
		}
	}
	if suites := e.Policy.AllowedCipherSuites; suites != nil {
		if len(suites) == 0 || len(suites) > MaxCipherSuites {
			add("policy.allowed_cipher_suites: must list from 1 to %d suites when set", MaxCipherSuites)
		}
		seen := map[string]bool{}
		for _, suite := range suites {
			if !cipherSuiteNames[suite] {
				add("policy.allowed_cipher_suites: %q is not a recognized TLS cipher suite", suite)
			}
			if seen[suite] {
				add("policy.allowed_cipher_suites: %q is listed more than once", suite)
			}
			seen[suite] = true
		}
	}
	if d := e.Policy.MaxHandshakeDuration; d.IsSet() && (d.Duration <= 0 || d.Duration > MaxTimeout) {
		add("policy.max_handshake_duration: must be greater than 0 and at most %s", MaxTimeout)
	}
	if pins := e.Policy.PinnedSPKISHA256; pins != nil {
		if len(pins) == 0 || len(pins) > MaxSPKIPins {
			add("policy.pinned_spki_sha256: must list from 1 to %d pins when set", MaxSPKIPins)
		}
		seenPin := map[string]bool{}
		for _, p := range pins {
			if !spkiPinPattern.MatchString(p) {
				add("policy.pinned_spki_sha256: %q must be 64 lowercase hex characters", p)
			}
			if seenPin[p] {
				add("policy.pinned_spki_sha256: %q is listed more than once", p)
			}
			seenPin[p] = true
		}
	}
	return errs
}

func validDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 ||
			!isDNSAlphaNumeric(label[0]) || !isDNSAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			char := label[i]
			if !isDNSAlphaNumeric(char) && char != '-' {
				return false
			}
		}
	}
	return true
}

func isDNSAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}

func resolve(baseDir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDir, filepath.FromSlash(path))
}
