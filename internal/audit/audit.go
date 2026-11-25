// Package audit performs a bounded TLS posture audit against a loopback target.
package audit

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/profile"
)

const (
	// SchemaVersion is the JSON schema version for audit reports.
	SchemaVersion = 1
	// DecisionPass means no required posture probe found an issue.
	DecisionPass = "pass"
	// DecisionFail means a required posture probe found an issue.
	DecisionFail = "fail"
	// DecisionInconclusive means one or more required probes lacked evidence.
	DecisionInconclusive = "inconclusive"
)

// Status describes the result of an audit rule or observation.
type Status string

const (
	// StatusPass means the server explicitly rejected a disallowed probe.
	StatusPass Status = "pass"
	// StatusFail means the server accepted a disallowed protocol or SNI probe.
	StatusFail Status = "fail"
	// StatusInconclusive means available evidence did not establish the result.
	StatusInconclusive Status = "inconclusive"
	// StatusObserved records non-policy session-resumption evidence.
	StatusObserved Status = "observed"
	// StatusSkipped means an optional probe could not be attempted.
	StatusSkipped Status = "skip"
)

// Report contains evidence from a fixed audit sequence for one loopback
// endpoint. It never contains private keys or client certificate material.
type Report struct {
	SchemaVersion int                 `json:"schema_version"`
	Endpoint      string              `json:"endpoint"`
	Address       string              `json:"address"`
	ServerName    string              `json:"server_name"`
	StartedAt     time.Time           `json:"started_at"`
	DurationMS    int64               `json:"duration_ms"`
	Decision      string              `json:"decision"`
	Findings      []Finding           `json:"findings"`
	Resumption    *ResumptionEvidence `json:"session_resumption,omitempty"`
}

// Finding records one posture rule and the handshakes used to evaluate it.
type Finding struct {
	Rule    string          `json:"rule"`
	Status  Status          `json:"status"`
	Message string          `json:"message"`
	Probes  []ProbeEvidence `json:"probes,omitempty"`
}

// ProbeEvidence describes one individual TLS handshake attempt.
type ProbeEvidence struct {
	Name                  string `json:"name"`
	Status                Status `json:"status"`
	Version               string `json:"version,omitempty"`
	CipherSuite           string `json:"cipher_suite,omitempty"`
	ServerNameSent        bool   `json:"server_name_sent"`
	PeerCertificateSHA256 string `json:"peer_certificate_sha256,omitempty"`
	Error                 string `json:"error,omitempty"`
}

// ResumptionEvidence reports whether the second TLS session was resumed.
type ResumptionEvidence struct {
	Status      Status `json:"status"`
	DidResume   *bool  `json:"did_resume,omitempty"`
	Description string `json:"description"`
	Error       string `json:"error,omitempty"`
}

type config struct {
	roots        *x509.CertPool
	certificates []tls.Certificate
}

// ValidateTarget rejects DNS names and all non-loopback addresses. Audits are
// intentionally limited to an explicit local lab and never resolve hostnames.
func ValidateTarget(e profile.Endpoint) error {
	if e.SPIFFEID != "" || e.SPIFFETrustDomain != "" {
		return errors.New("audit does not support SPIFFE identity targets")
	}
	if e.StartTLS != "" {
		return errors.New("audit does not support STARTTLS targets")
	}
	host, _, err := net.SplitHostPort(e.Address)
	if err != nil {
		return fmt.Errorf("audit address must be a literal loopback IP: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("audit is restricted to literal loopback IP addresses")
	}
	return nil
}

// Run performs a baseline handshake followed by bounded TLS version, weak
// cipher, SNI, and session-resumption probes. Each audit shares the endpoint's
// timeout budget and stops early if the baseline is not verified.
func Run(ctx context.Context, e profile.Endpoint) (Report, error) {
	if ctx == nil {
		return Report{}, errors.New("audit context is required")
	}
	if err := ValidateTarget(e); err != nil {
		return Report{}, err
	}
	if e.Timeout.Duration <= 0 || e.Timeout.Duration > profile.MaxTimeout {
		return Report{}, fmt.Errorf("audit timeout must be greater than 0 and at most %s", profile.MaxTimeout)
	}
	material, err := loadConfig(e)
	if err != nil {
		return Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout.Duration)
	defer cancel()

	started := time.Now()
	report := Report{
		SchemaVersion: SchemaVersion,
		Endpoint:      e.Name,
		Address:       e.Address,
		ServerName:    e.ServerName,
		StartedAt:     started.UTC(),
		Findings:      []Finding{},
	}
	baseline, err := handshake(ctx, e, material, e.ServerName, tls.VersionTLS12, tls.VersionTLS13, false)
	if err != nil {
		report.Decision = DecisionInconclusive
		report.Findings = append(report.Findings,
			Finding{Rule: "baseline", Status: StatusInconclusive, Message: "verified baseline handshake failed: " + err.Error()},
			Finding{Rule: "reject_below_min_tls_version", Status: StatusInconclusive, Message: "not tested because the verified baseline failed"},
			Finding{Rule: "reject_weak_tls12_ciphers", Status: StatusInconclusive, Message: "not tested because the verified baseline failed"},
			Finding{Rule: "require_strict_sni", Status: StatusInconclusive, Message: "not tested because the verified baseline failed"},
		)
		report.Resumption = &ResumptionEvidence{Status: StatusInconclusive, Description: "not tested because the verified baseline failed"}
		report.DurationMS = time.Since(started).Milliseconds()
		return report, nil
	}
	report.Findings = append(report.Findings, Finding{
		Rule: "baseline", Status: StatusPass, Message: "server certificate verified",
		Probes: []ProbeEvidence{baseline},
	})

	floor, version := lowerVersion(e.Policy.MinTLSVersion)
	floorProbe, floorErr := handshake(ctx, e, material, e.ServerName, version, version, false)
	report.Findings = append(report.Findings, rejectionFinding(
		"reject_below_min_tls_version", "protocol_floor", floorProbe, floorErr,
		[]string{"protocol version", "protocol_version"},
		fmt.Sprintf("reject TLS %s below the configured TLS %s minimum", floor, e.Policy.MinTLSVersion),
	))

	weakProbe, weakErr := handshakeWithCiphers(ctx, e, material, e.ServerName)
	report.Findings = append(report.Findings, rejectionFinding(
		"reject_weak_tls12_ciphers", "weak_tls12_ciphers", weakProbe, weakErr,
		[]string{"handshake failure", "no cipher", "no shared cipher", "protocol version"},
		"reject the offered TLS 1.2 CBC cipher suites",
	))

	missingSNI, missingErr := handshake(ctx, e, material, "", tls.VersionTLS12, tls.VersionTLS13, true)
	canarySNI, canaryErr := handshake(ctx, e, material, "tlswatch-audit.invalid", tls.VersionTLS12, tls.VersionTLS13, true)
	report.Findings = append(report.Findings, sniFinding(missingSNI, missingErr, canarySNI, canaryErr))

	report.Resumption = observeResumption(ctx, e)
	report.Decision = decision(report.Findings, report.Resumption)
	report.DurationMS = time.Since(started).Milliseconds()
	return report, nil
}

func loadConfig(e profile.Endpoint) (config, error) {
	data, err := os.ReadFile(e.Trust.CAFile)
	if err != nil {
		return config{}, fmt.Errorf("read ca_file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return config{}, fmt.Errorf("ca_file %s contains no PEM certificates", e.Trust.CAFile)
	}
	material := config{roots: roots}
	if cert := e.ClientCertificate; cert != nil {
		pair, err := tls.LoadX509KeyPair(cert.CertFile, cert.KeyFile)
		if err != nil {
			return config{}, fmt.Errorf("load client_certificate: %w", err)
		}
		material.certificates = []tls.Certificate{pair}
	}
	return material, nil
}

func handshake(ctx context.Context, e profile.Endpoint, material config, serverName string, minVersion, maxVersion uint16, verifyWithoutName bool) (ProbeEvidence, error) {
	tlsConfig := &tls.Config{
		RootCAs:      material.roots,
		Certificates: material.certificates,
		ServerName:   serverName,
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		NextProtos:   append([]string(nil), e.ALPN...),
	}
	if verifyWithoutName {
		tlsConfig.InsecureSkipVerify = true // VerifyConnection performs chain-only verification below.
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			return verifyChain(state.PeerCertificates, material.roots)
		}
	}
	return connect(ctx, e, tlsConfig, sendsSNI(serverName))
}

func handshakeWithCiphers(ctx context.Context, e profile.Endpoint, material config, serverName string) (ProbeEvidence, error) {
	tlsConfig := &tls.Config{
		RootCAs:      material.roots,
		Certificates: material.certificates,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		},
		NextProtos: append([]string(nil), e.ALPN...),
	}
	return connect(ctx, e, tlsConfig, sendsSNI(serverName))
}

func sendsSNI(serverName string) bool {
	return serverName != "" && net.ParseIP(serverName) == nil
}

func verifyChain(certs []*x509.Certificate, roots *x509.CertPool) error {
	if len(certs) == 0 {
		return errors.New("peer sent no certificate")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func connect(ctx context.Context, e profile.Endpoint, cfg *tls.Config, sendsSNI bool) (ProbeEvidence, error) {
	evidence := ProbeEvidence{Name: "handshake", ServerNameSent: sendsSNI}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Address)
	if err != nil {
		evidence.Error = err.Error()
		return evidence, err
	}
	conn := tls.Client(raw, cfg)
	defer conn.Close()
	err = conn.HandshakeContext(ctx)
	state := conn.ConnectionState()
	if state.Version != 0 {
		evidence.Version = versionName(state.Version)
		evidence.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	}
	if len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		evidence.PeerCertificateSHA256 = hex.EncodeToString(sum[:])
	}
	if err != nil {
		evidence.Error = err.Error()
		return evidence, err
	}
	return evidence, nil
}

func lowerVersion(minimum string) (string, uint16) {
	if minimum == profile.TLS12 {
		return "1.1", tls.VersionTLS11
	}
	return profile.TLS12, tls.VersionTLS12
}

func rejectionFinding(rule, probeName string, evidence ProbeEvidence, err error, acceptedAlerts []string, expectation string) Finding {
	evidence.Name = probeName
	switch {
	case err == nil:
		evidence.Status = StatusFail
		return Finding{Rule: rule, Status: StatusFail, Message: fmt.Sprintf("server accepted %s", probeName), Probes: []ProbeEvidence{evidence}}
	case isRemoteAlert(err, acceptedAlerts):
		evidence.Status = StatusPass
		return Finding{Rule: rule, Status: StatusPass, Message: "server rejected the probe and " + expectation, Probes: []ProbeEvidence{evidence}}
	default:
		evidence.Status = StatusInconclusive
		return Finding{Rule: rule, Status: StatusInconclusive, Message: "could not confirm server rejection: " + err.Error(), Probes: []ProbeEvidence{evidence}}
	}
}

func sniFinding(noSNI ProbeEvidence, noSNIError error, canary ProbeEvidence, canaryError error) Finding {
	noSNI.Name = "missing_sni"
	canary.Name = "unmatched_sni"
	probes := []ProbeEvidence{noSNI, canary}
	for i, err := range []error{noSNIError, canaryError} {
		switch {
		case err == nil:
			probes[i].Status = StatusFail
		case probes[i].PeerCertificateSHA256 != "":
			probes[i].Status = StatusFail
		case isRemoteAlert(err, []string{"unrecognized name", "unrecognized_name"}):
			probes[i].Status = StatusPass
		default:
			probes[i].Status = StatusInconclusive
		}
	}
	switch {
	case probes[0].Status == StatusFail || probes[1].Status == StatusFail:
		return Finding{Rule: "require_strict_sni", Status: StatusFail, Message: "server did not explicitly reject missing or unmatched SNI; inspect returned certificate evidence", Probes: probes}
	case probes[0].Status == StatusPass && probes[1].Status == StatusPass:
		return Finding{Rule: "require_strict_sni", Status: StatusPass, Message: "server rejected both missing and unmatched SNI", Probes: probes}
	default:
		return Finding{Rule: "require_strict_sni", Status: StatusInconclusive, Message: "server rejection of missing and unmatched SNI could not be confirmed", Probes: probes}
	}
}

func isRemoteAlert(err error, accepted []string) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, expected := range accepted {
		if strings.Contains(message, expected) {
			return true
		}
	}
	return false
}

func observeResumption(ctx context.Context, e profile.Endpoint) *ResumptionEvidence {
	if e.HTTP == nil {
		return &ResumptionEvidence{Status: StatusSkipped, Description: "an HTTP request is required to receive TLS 1.3 session tickets"}
	}
	if len(e.ALPN) > 0 && !slices.Contains(e.ALPN, "http/1.1") {
		return &ResumptionEvidence{Status: StatusSkipped, Description: "the profile does not offer HTTP/1.1 for the session-ticket request"}
	}
	resumeEndpoint := e
	resumeEndpoint.ResumeSessions = true
	resumeEndpoint.ALPN = []string{"http/1.1"}
	resumeEndpoint.Revocation.Mode = "passive"
	target, err := probe.Prepare(resumeEndpoint)
	if err != nil {
		return &ResumptionEvidence{Status: StatusInconclusive, Description: "could not prepare the session probe", Error: err.Error()}
	}
	first := probe.Run(ctx, target, nil)
	if first.Error != nil || first.TLS == nil {
		return &ResumptionEvidence{Status: StatusInconclusive, Description: "first session probe failed", Error: observationError(first)}
	}
	second := probe.Run(ctx, target, nil)
	if second.Error != nil || second.TLS == nil || second.TLS.DidResume == nil {
		return &ResumptionEvidence{Status: StatusInconclusive, Description: "second session probe failed", Error: observationError(second)}
	}
	if *second.TLS.DidResume {
		return &ResumptionEvidence{Status: StatusObserved, DidResume: second.TLS.DidResume, Description: "server accepted a cached TLS session"}
	}
	return &ResumptionEvidence{Status: StatusObserved, DidResume: second.TLS.DidResume, Description: "server completed a fresh handshake; session resumption was not observed"}
}

func observationError(obs probe.Observation) string {
	if obs.Error == nil {
		return "verified TLS evidence was not recorded"
	}
	return obs.Error.Message
}

func decision(findings []Finding, resumption *ResumptionEvidence) string {
	inconclusive := false
	for _, finding := range findings {
		switch finding.Status {
		case StatusFail:
			return DecisionFail
		case StatusInconclusive:
			inconclusive = true
		}
	}
	if resumption != nil && resumption.Status == StatusInconclusive {
		inconclusive = true
	}
	if inconclusive {
		return DecisionInconclusive
	}
	return DecisionPass
}

func versionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return profile.TLS12
	case tls.VersionTLS13:
		return profile.TLS13
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

// WriteFile atomically writes an audit report so readers never see partial JSON.
func (r Report) WriteFile(path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tlswatch-audit-*.json")
	if err != nil {
		return fmt.Errorf("create audit report: %w", err)
	}
	defer os.Remove(tmp.Name())
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		tmp.Close()
		return fmt.Errorf("write audit report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write audit report: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace audit report: %w", err)
	}
	return nil
}
