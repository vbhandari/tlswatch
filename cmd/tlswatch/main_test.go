package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/artifact"
	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
	"github.com/vbhandari/tlswatch/internal/reportdiff"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

// labDir writes disposable trust material and returns the directory that
// profiles reference with relative paths.
func labDir(t *testing.T, ca *testpki.CA) string {
	dir := t.TempDir()
	client := ca.Client("tlswatch checker")
	testpki.WriteFile(t, dir, "ca.pem", ca.CertPEM)
	testpki.WriteFile(t, dir, "client.pem", client.CertPEM)
	testpki.WriteFile(t, dir, "client-key.pem", client.KeyPEM)
	return dir
}

func serve(t *testing.T, leaf *testpki.Leaf, clientCAs *testpki.CA) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if clientCAs != nil {
		srv.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		srv.TLS.ClientCAs = clientCAs.Pool()
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func writeProfile(t *testing.T, dir, body string) string {
	return testpki.WriteFile(t, dir, "profile.yaml", []byte("version: 1\nendpoints:\n"+body))
}

func endpointYAML(name, addr, extra string) string {
	return fmt.Sprintf("  - name: %s\n    address: %q\n    server_name: localhost\n    timeout: 5s\n    trust: {ca_file: ca.pem}\n%s", name, addr, extra)
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCheckWritesReportAndSeparatesPolicyFailures(t *testing.T) {
	ca := testpki.NewCA(t, "cli test CA")
	dir := labDir(t, ca)
	mtls := serve(t, ca.Localhost(time.Now().Add(6*time.Hour)), ca)
	plain := serve(t, ca.Localhost(time.Now().Add(6*time.Hour)), nil)
	profilePath := writeProfile(t, dir,
		endpointYAML("mtls-ok", mtls, "    client_certificate: {cert_file: client.pem, key_file: client-key.pem}\n    http: {path: /healthz, expect_status: 200}\n    policy: {min_remaining_validity: 1h}\n")+
			endpointYAML("expiring-soon", plain, "    policy: {min_remaining_validity: 24h}\n")+
			endpointYAML("mtls-no-client", mtls, "    http: {path: /healthz, expect_status: 200}\n"))
	reportPath := filepath.Join(dir, "report.json")

	code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-report", reportPath)
	if code != exitPolicy {
		t.Fatalf("exit = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitPolicy, stdout, stderr)
	}
	for _, want := range []string{
		"PASS mtls-ok",
		"FAIL expiring-soon\n  fail min_remaining_validity:",
		"FAIL mtls-no-client\n  fail http_status: GET /healthz failed (",
		"3 endpoint(s): 1 passed, 2 failed",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout)
		}
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != report.SchemaVersion || rep.Summary.Failed != 2 || len(rep.Results) != 3 {
		t.Fatalf("report = %+v", rep.Summary)
	}
	if obs := rep.Results[1].Observation; obs.TLS == nil || obs.Error != nil {
		t.Errorf("expiring endpoint should still have clean TLS evidence: %+v", obs)
	}
	if obs := rep.Results[2].Observation; obs.TLS == nil || !obs.TLS.ClientCertificateRequested || obs.TLS.ClientCertificatePresented || obs.Error == nil || obs.Error.Stage != "http" {
		t.Errorf("missing-client evidence = %+v", obs)
	}

	// CI sets this to publish a real lab report as a workflow artifact.
	if dest := os.Getenv("TLSWATCH_ARTIFACT_DIR"); dest != "" {
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dest, "lab-report.json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckAllPassAndStdoutReport(t *testing.T) {
	ca := testpki.NewCA(t, "cli test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("ok", addr, ""))

	code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-report", "-")
	if code != exitPass {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("stdout is not only JSON: %v\n%s", err, stdout)
	}
	if !rep.Passed() || !strings.Contains(stderr, "PASS ok") {
		t.Errorf("report = %+v, stderr = %q", rep.Summary, stderr)
	}
}

func TestCheckWritesCIReportsInProfileOrder(t *testing.T) {
	ca := testpki.NewCA(t, "CI reports CA")
	dir := labDir(t, ca)
	address := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir,
		endpointYAML("zeta", address, "")+
			endpointYAML("middle", address, "    policy: {require_ocsp_staple: true}\n")+
			endpointYAML("alpha", address, ""))
	jsonPath := filepath.Join(dir, "check.json")
	junitPath := filepath.Join(dir, "check.xml")
	sarifPath := filepath.Join(dir, "check.sarif")
	metricsPath := filepath.Join(dir, "check.metrics")
	dbPath := filepath.Join(dir, "checks.db")

	code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-concurrency", "3",
		"-report", jsonPath, "-junit", junitPath, "-sarif", sarifPath, "-metrics", metricsPath, "-db", dbPath)
	if code != exitPolicy || stderr != "" ||
		!strings.Contains(stdout, "3 endpoint(s): 2 passed, 1 failed") {
		t.Fatalf("check exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var result report.Report
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Results) != 3 || result.Results[0].Endpoint != "zeta" ||
		result.Results[1].Endpoint != "middle" || result.Results[2].Endpoint != "alpha" ||
		result.Results[1].Decision != policy.Fail {
		t.Fatalf("ordered check results = %+v", result.Results)
	}
	junit, err := os.ReadFile(junitPath)
	if err != nil || !bytes.Contains(junit, []byte(`tests="3" failures="1"`)) {
		t.Fatalf("JUnit report = %q, err = %v", junit, err)
	}
	sarif, err := os.ReadFile(sarifPath)
	if err != nil || !json.Valid(sarif) || !bytes.Contains(sarif, []byte(`"ruleId": "ocsp_staple"`)) {
		t.Fatalf("SARIF report = %q, err = %v", sarif, err)
	}
	metrics, err := os.ReadFile(metricsPath)
	if err != nil || !bytes.Contains(metrics, []byte(`tlswatch_endpoint_pass{endpoint="middle"} 0`)) ||
		!bytes.Contains(metrics, []byte("tlswatch_handshake_duration_ms")) || !bytes.Contains(metrics, []byte("# EOF")) {
		t.Fatalf("OpenMetrics report = %q, err = %v", metrics, err)
	}
	store, err := history.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	entries, queryErr := store.RunResults(1)
	closeErr := store.Close()
	if queryErr != nil || closeErr != nil || len(entries) != 3 {
		t.Fatalf("concurrent history results = %d, query=%v close=%v", len(entries), queryErr, closeErr)
	}
}

func TestCheckJUnitStdoutKeepsSummaryOnStderr(t *testing.T) {
	ca := testpki.NewCA(t, "JUnit stdout CA")
	dir := labDir(t, ca)
	profilePath := writeProfile(t, dir, endpointYAML("ok", serve(t, ca.Localhost(time.Time{}), nil), ""))
	code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-junit", "-")
	if code != exitPass || !strings.Contains(stderr, "PASS ok") {
		t.Fatalf("check exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	var suite struct {
		Name  string `xml:"name,attr"`
		Tests int    `xml:"tests,attr"`
	}
	if err := xml.Unmarshal([]byte(stdout), &suite); err != nil || suite.Name != "tlswatch" || suite.Tests != 1 {
		t.Fatalf("JUnit stdout = %q, suite=%+v, err=%v", stdout, suite, err)
	}
}

func TestCheckRequiresConfiguredOCSPStaple(t *testing.T) {
	ca := testpki.NewCA(t, "cli lifecycle CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	path := writeProfile(t, dir, endpointYAML("lab", addr, "    policy: {require_ocsp_staple: true}\n"))
	code, stdout, stderr := runCLI("check", "-profiles", path, "-report", "-")
	if code != exitPolicy {
		t.Fatalf("exit = %d, stdout = %s, stderr = %s", code, stdout, stderr)
	}
	var result report.Report
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != report.SchemaVersion || len(result.Results) != 1 || result.Results[0].Observation.TLS.Lifecycle == nil ||
		result.Results[0].Observation.TLS.Lifecycle.Staple.Presented || !strings.Contains(stderr, "fail ocsp_staple") {
		t.Fatalf("report = %+v, stderr = %s", result, stderr)
	}
}

func TestAuditRejectsNonLoopbackTargetsBeforeConnecting(t *testing.T) {
	ca := testpki.NewCA(t, "audit CLI CA")
	dir := labDir(t, ca)
	profilePath := writeProfile(t, dir, endpointYAML("remote", "192.0.2.1:443", ""))
	code, stdout, stderr := runCLI("audit", "-profiles", profilePath)
	if code != exitError || stdout != "" ||
		!strings.Contains(stderr, "audit is restricted to literal loopback IP addresses") {
		t.Fatalf("audit exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
}

func TestAuditWritesPostureReport(t *testing.T) {
	ca := testpki.NewCA(t, "audit report CA")
	dir := labDir(t, ca)
	address := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("lab", address, ""))
	reportPath := filepath.Join(dir, "audit.json")
	code, stdout, stderr := runCLI("audit", "-profiles", profilePath, "-report", reportPath)
	if code != exitPolicy || stderr != "" || !strings.Contains(stdout, "AUDIT FAIL lab") {
		t.Fatalf("audit exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		SchemaVersion int    `json:"schema_version"`
		Decision      string `json:"decision"`
		Findings      []struct {
			Rule   string `json:"rule"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != 1 || result.Decision != "fail" {
		t.Fatalf("audit report = %+v", result)
	}
	foundSNI := false
	for _, finding := range result.Findings {
		if finding.Rule == "require_strict_sni" && finding.Status == "fail" {
			foundSNI = true
		}
	}
	if !foundSNI {
		t.Fatalf("audit report lacks strict-SNI failure: %+v", result.Findings)
	}
}

func TestAuditReportCannotOverwriteProfile(t *testing.T) {
	dir := t.TempDir()
	profilePath := writeProfile(t, dir, "  - name: local\n    address: 127.0.0.1:443\n    server_name: localhost\n")
	before, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI("audit", "-profiles", profilePath, "-report", profilePath)
	after, readErr := os.ReadFile(profilePath)
	if code != exitError || readErr != nil || string(after) != string(before) ||
		!strings.Contains(stderr, "audit: -report output must not overwrite -profiles") {
		t.Fatalf("audit overwrite guard: exit=%d, stderr=%q, readErr=%v", code, stderr, readErr)
	}
}

func TestInspectCommandJSONChecksSeparateKeyWithoutExposingIt(t *testing.T) {
	ca := testpki.NewCA(t, "inspect CLI CA")
	leaf := ca.Localhost(time.Time{})
	dir := t.TempDir()
	certPath := testpki.WriteFile(t, dir, "bundle.pem", append(append([]byte(nil), leaf.ChainPEM...), ca.RootPEM...))
	keyPath := testpki.WriteFile(t, dir, "private-key.pem", leaf.KeyPEM)

	code, stdout, stderr := runCLI("inspect", "-format", "json", "-key", keyPath, certPath)
	if code != exitPass || stderr != "" {
		t.Fatalf("inspect exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	var result artifact.Document
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("inspect output is not JSON: %v\n%s", err, stdout)
	}
	if result.SchemaVersion != artifact.SchemaVersion || !result.Valid || result.ChainOrdered == nil || !*result.ChainOrdered ||
		result.KeyPairMatch == nil || !*result.KeyPairMatch ||
		strings.Contains(stdout, "PRIVATE KEY") || strings.Contains(stdout, strings.TrimSpace(string(leaf.KeyPEM))) {
		t.Fatalf("inspect result leaked or missed evidence: %s", stdout)
	}

	wrongKeyPath := testpki.WriteFile(t, dir, "wrong-key.pem", ca.Client("wrong").KeyPEM)
	code, stdout, stderr = runCLI("inspect", "-key", wrongKeyPath, certPath)
	if code != exitPolicy || !strings.Contains(stdout, "key pair match: no") || stderr != "" {
		t.Fatalf("mismatched inspect exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
}

func TestWriteInspectionSummaryOmitsEmptyCurveParentheses(t *testing.T) {
	doc := artifact.Document{
		Valid: true, ArtifactType: "certificate",
		Certificates: []artifact.Certificate{{
			PublicKeyAlgorithm: "RSA", PublicKeyBits: 2048,
		}},
	}
	var output bytes.Buffer
	if err := writeInspectionSummary(&output, "artifact.pem", doc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "()") ||
		!strings.Contains(output.String(), "key: RSA 2048 bits\n") {
		t.Fatalf("inspection summary contains empty curve formatting:\n%s", output.String())
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPath := testpki.WriteFile(t, t.TempDir(), "request.pem",
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request}))
	csr, err := artifact.InspectFile(csrPath, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := writeInspectionSummary(&output, csrPath, csr); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "CSR key: Ed25519 256 bits ()") ||
		!strings.Contains(output.String(), "CSR key: Ed25519 256 bits\n") {
		t.Fatalf("CSR summary contains empty curve formatting:\n%s", output.String())
	}
}

func TestHistoryDriftIncludesReplicaChanges(t *testing.T) {
	got := historyDrift(&report.Drift{Replicas: []report.ReplicaDrift{{
		Address: "192.0.2.1",
		Changes: []report.DriftChange{{Field: report.DriftReplicaRemoved, Previous: "present", Current: "absent"}},
	}}})
	if !strings.Contains(got, "192.0.2.1") || !strings.Contains(got, report.DriftReplicaRemoved) {
		t.Fatalf("history drift = %q", got)
	}
}

func TestHistoryShowsReplicaTLSAndDrift(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "history.db")
	store, err := history.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	run := report.New("profile.yaml", now, []report.Result{{
		Endpoint: "replicated", Decision: policy.Fail,
		Observation: probe.Observation{Replicas: []probe.ReplicaObservation{
			{Address: "127.0.0.1:443", TLS: &probe.TLSState{
				Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "replica-leaf-sha"}},
			}},
			{Address: "127.0.0.2:443", TLS: &probe.TLSState{
				Version: "1.2", VerifiedChain: []probe.Certificate{{SHA256: "another-leaf-sha"}},
			}},
		}},
		Drift: &report.Drift{ComparedWith: now.Add(-time.Minute), Replicas: []report.ReplicaDrift{{
			Address: "127.0.0.1",
			Changes: []report.DriftChange{{Field: report.DriftReplicaRemoved, Previous: "present", Current: "absent"}},
		}}},
	}})
	if err := store.Record(&run); err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI("history", "-db", dbPath)
	for _, want := range []string{
		"127.0.0.1:443=1.3", "127.0.0.2:443=1.2",
		"127.0.0.1:443=replica-leaf-sha", "127.0.0.2:443=another-leaf-sha", report.DriftReplicaRemoved,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("history output missing %q:\n%s", want, stdout)
		}
	}
	if code != exitPass || stderr != "" || strings.Contains(stdout, "\tFAIL\t\t\t") {
		t.Fatalf("history exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
}

func TestDiffCommandComparesReportFiles(t *testing.T) {
	dir := t.TempDir()
	beforePath := filepath.Join(dir, "before.json")
	afterPath := filepath.Join(dir, "after.json")
	before := report.New("profile.yaml", time.Now(), []report.Result{{
		Endpoint: "api", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "api", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a"}}},
		},
	}})
	after := report.New("profile.yaml", time.Now(), []report.Result{{
		Endpoint: "api", Decision: policy.Fail, Observation: probe.Observation{
			Endpoint: "api", TLS: &probe.TLSState{Version: "1.2", VerifiedChain: []probe.Certificate{{SHA256: "leaf-b"}}},
		},
	}})
	writeReportTestFile(t, beforePath, before)
	writeReportTestFile(t, afterPath, after)

	code, stdout, stderr := runCLI("diff", beforePath, afterPath)
	if code != exitPolicy || stderr != "" ||
		!strings.Contains(stdout, "REGRESSION api: pass -> fail") ||
		!strings.Contains(stdout, "CERTIFICATE ROTATION api") ||
		!strings.Contains(stdout, "TLS SHIFT api tls_version: 1.3 -> 1.2") {
		t.Fatalf("diff exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI("diff", "-format", "json", beforePath, afterPath)
	var result reportdiff.Document
	if code != exitPolicy || stderr != "" || json.Unmarshal([]byte(stdout), &result) != nil ||
		result.SchemaVersion != reportdiff.SchemaVersion ||
		result.Regressions != 1 || result.Before != beforePath || result.After != afterPath {
		t.Fatalf("JSON diff exit=%d, result=%+v, stdout=%q, stderr=%q", code, result, stdout, stderr)
	}
}

func TestDiffCommandReportsRotationWithoutFailingGate(t *testing.T) {
	dir := t.TempDir()
	beforePath := filepath.Join(dir, "before.json")
	afterPath := filepath.Join(dir, "after.json")
	before := report.New("profile.yaml", time.Now(), []report.Result{{
		Endpoint: "api", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "api", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{
				{SHA256: "leaf-a", SPKISHA256: "spki-a"}, {SHA256: "issuer-a"},
			}},
		},
	}})
	after := report.New("profile.yaml", time.Now(), []report.Result{{
		Endpoint: "api", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "api", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{
				{SHA256: "leaf-b", SPKISHA256: "spki-b"}, {SHA256: "issuer-b"},
			}},
		},
	}})
	writeReportTestFile(t, beforePath, before)
	writeReportTestFile(t, afterPath, after)
	code, stdout, stderr := runCLI("diff", beforePath, afterPath)
	if code != exitPass || stderr != "" || !strings.Contains(stdout, "CERTIFICATE ROTATION api") ||
		!strings.Contains(stdout, "0 regression(s)") {
		t.Fatalf("rotation diff exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	for _, expected := range []string{
		"CERTIFICATE ROTATION api leaf_certificate_sha256: leaf-a -> leaf-b",
		"CERTIFICATE ROTATION api leaf_spki_sha256: spki-a -> spki-b",
		"CERTIFICATE ROTATION api issuer_sha256: issuer-a -> issuer-b",
	} {
		if !strings.Contains(stdout, expected) {
			t.Errorf("rotation diff missing %q: %s", expected, stdout)
		}
	}
}

func TestDiffCommandComparesSQLiteRunsReadOnly(t *testing.T) {
	dir := t.TempDir()
	databasePath := filepath.Join(dir, "diff-history.db")
	store, err := history.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	before := report.New("profile.yaml", at, []report.Result{{
		Endpoint: "api", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "api", Address: "127.0.0.1:443", ServerName: "localhost", StartedAt: at,
			TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a"}}},
		},
	}})
	after := report.New("profile.yaml", at.Add(time.Minute), []report.Result{{
		Endpoint: "api", Decision: policy.Fail, Observation: probe.Observation{
			Endpoint: "api", Address: "127.0.0.1:443", ServerName: "localhost", StartedAt: at.Add(time.Minute),
			TLS: &probe.TLSState{Version: "1.2", VerifiedChain: []probe.Certificate{{SHA256: "leaf-b"}}},
		},
	}})
	if err := store.Record(&before); err != nil {
		t.Fatal(err)
	}
	if err := store.Record(&after); err != nil {
		t.Fatal(err)
	}
	entries, err := store.History("api", 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI("diff", "-db", databasePath,
		"-from", fmt.Sprint(entries[1].RunID), "-to", fmt.Sprint(entries[0].RunID))
	if code != exitPolicy || stderr != "" || !strings.Contains(stdout, "REGRESSION api: pass -> fail") {
		t.Fatalf("SQLite diff exit=%d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
}

func writeReportTestFile(t *testing.T, path string, value report.Report) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := value.Encode(file); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckPersistsHistoryAndAddsDriftToReport(t *testing.T) {
	ca := testpki.NewCA(t, "history CLI test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("stable", addr, ""))
	dbPath := filepath.Join(dir, "history.db")

	for i := 1; i <= 2; i++ {
		reportPath := filepath.Join(dir, fmt.Sprintf("report-%d.json", i))
		code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-db", dbPath, "-report", reportPath)
		if code != exitPass {
			t.Fatalf("check %d exit = %d, stdout=%q stderr=%q", i, code, stdout, stderr)
		}
		data, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatal(err)
		}
		var rep report.Report
		if err := json.Unmarshal(data, &rep); err != nil {
			t.Fatal(err)
		}
		if rep.SchemaVersion != report.SchemaVersion || len(rep.Results) != 1 {
			t.Fatalf("report %d = %+v", i, rep)
		}
		if i == 1 && rep.Results[0].Drift != nil {
			t.Errorf("first check drift = %+v", rep.Results[0].Drift)
		}
		if i == 2 && (rep.Results[0].Drift == nil || len(rep.Results[0].Drift.Changes) != 0) {
			t.Errorf("second check drift = %+v", rep.Results[0].Drift)
		}
	}

	code, stdout, stderr := runCLI("history", "-db", dbPath, "-endpoint", "stable", "-limit", "1")
	if code != exitPass || stderr != "" {
		t.Fatalf("history exit = %d, stdout=%q, stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "ENDPOINT") || !strings.Contains(stdout, "stable") ||
		!strings.Contains(stdout, "none") || strings.Contains(stdout, "not compared") {
		t.Errorf("history output = %q", stdout)
	}
}

func TestWatchRunsFiniteCyclesAndPersistsEach(t *testing.T) {
	ca := testpki.NewCA(t, "watch CLI test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("watched", addr, "    policy: {min_remaining_validity: 48h}\n"))
	dbPath := filepath.Join(dir, "watch.db")

	code, stdout, stderr := runCLI("watch", "-profiles", profilePath, "-runs", "2", "-interval", "1s", "-db", dbPath)
	if code != exitPolicy {
		t.Fatalf("watch exit = %d, want policy failure; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Count(stdout, "Run ") != 2 || strings.Count(stdout, "FAIL watched") != 2 {
		t.Errorf("watch output = %q", stdout)
	}

	code, stdout, stderr = runCLI("history", "-db", dbPath, "-endpoint", "watched", "-limit", "10")
	if code != exitPass || stderr != "" {
		t.Fatalf("history exit = %d, stdout=%q stderr=%q", code, stdout, stderr)
	}
	if lines := strings.Split(strings.TrimSpace(stdout), "\n"); len(lines) != 3 {
		t.Errorf("history rows = %d, output=%q", len(lines)-1, stdout)
	}
}

func TestM11CheckAndWatchPersistHandshakeEvidence(t *testing.T) {
	ca := testpki.NewCA(t, "M11 CLI test CA")
	dir := labDir(t, ca)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.Localhost(time.Time{}).TLS},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
	}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	extra := "    alpn: [http/1.1]\n" +
		"    resume_sessions: true\n" +
		"    client_certificate: {cert_file: client.pem, key_file: client-key.pem}\n" +
		"    http: {path: /healthz, expect_status: 200}\n" +
		"    policy:\n" +
		"      expected_alpn: http/1.1\n" +
		"      allowed_cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256]\n" +
		"      require_forward_secrecy: true\n" +
		"      max_handshake_duration: 5s\n"
	profilePath := writeProfile(t, dir, endpointYAML("watched", server.Listener.Addr().String(), extra))
	code, stdout, stderr := runCLI("check", "-profiles", profilePath, "-report", "-")
	if code != exitPass {
		t.Fatalf("check exit = %d, stdout=%q stderr=%q", code, stdout, stderr)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != report.SchemaVersion || len(rep.Results) != 1 || !rep.Passed() {
		t.Fatalf("report = %+v", rep)
	}
	result := rep.Results[0]
	obs := result.Observation
	if obs.TLS == nil || obs.TLS.DidResume == nil || *obs.TLS.DidResume ||
		obs.TLS.ALPN != "http/1.1" || obs.TLS.CipherSuite == "" || obs.TLS.KeyExchangeGroup == "" ||
		!obs.TLS.ClientCertificateRequested || !obs.TLS.ClientCertificatePresented {
		t.Fatalf("TLS evidence = %+v", obs.TLS)
	}
	if obs.Timings == nil || obs.Timings.ConnectMS == nil || obs.Timings.HandshakeMS == nil ||
		*obs.Timings.HandshakeMS <= 0 || obs.Timings.HTTPMS == nil {
		t.Fatalf("phase timings = %+v", obs.Timings)
	}
	findings := make(map[string]policy.Status)
	for _, finding := range result.Findings {
		findings[finding.Rule] = finding.Status
	}
	for _, rule := range []string{
		policy.RuleExpectedALPN, policy.RuleAllowedCipherSuite,
		policy.RuleForwardSecrecy, policy.RuleMaxHandshakeDuration,
	} {
		if findings[rule] != policy.Pass {
			t.Errorf("%s finding = %q", rule, findings[rule])
		}
	}

	dbPath := filepath.Join(dir, "watch-m11.db")
	code, stdout, stderr = runCLI("watch", "-profiles", profilePath, "-runs", "2", "-interval", "1s", "-db", dbPath)
	if code != exitPass {
		t.Fatalf("watch exit = %d, stdout=%q stderr=%q", code, stdout, stderr)
	}
	store, err := history.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	entries, readErr := store.History("watched", 2)
	closeErr := store.Close()
	if readErr != nil || closeErr != nil || len(entries) != 2 {
		t.Fatalf("watch history = %+v, read=%v, close=%v", entries, readErr, closeErr)
	}
	latest, first := entries[0].Result.Observation.TLS, entries[1].Result.Observation.TLS
	if first == nil || first.DidResume == nil || *first.DidResume ||
		latest == nil || latest.DidResume == nil || !*latest.DidResume ||
		latest.ALPN != "http/1.1" || latest.PeerCertificatesCount != 0 || len(latest.VerifiedChain) == 0 {
		t.Fatalf("watch handshake evidence: first=%+v latest=%+v", first, latest)
	}
}

type cancelAfterWriter struct {
	buffer    bytes.Buffer
	cancel    context.CancelFunc
	trigger   string
	cancelled bool
}

func (w *cancelAfterWriter) Write(p []byte) (int, error) {
	n, err := w.buffer.Write(p)
	if !w.cancelled && strings.Contains(w.buffer.String(), w.trigger) {
		w.cancelled = true
		w.cancel()
	}
	return n, err
}

func (w *cancelAfterWriter) String() string { return w.buffer.String() }

func TestWatchCancellationDuringWaitStopsBeforeNextRun(t *testing.T) {
	ca := testpki.NewCA(t, "watch cancellation test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("watched", addr, ""))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &cancelAfterWriter{
		cancel:  cancel,
		trigger: "1 endpoint(s): 1 passed, 0 failed",
	}
	var stderr bytes.Buffer
	code, err := watch(ctx, []string{
		"-profiles", profilePath, "-runs", "3", "-interval", "1h",
	}, stdout, &stderr)
	if err != nil || code != exitPass {
		t.Fatalf("watch exit = %d, err=%v, stdout=%q, stderr=%q", code, err, stdout.String(), stderr.String())
	}
	if strings.Count(stdout.String(), "Run ") != 1 || !strings.Contains(stdout.String(), "watch stopped: canceled") {
		t.Errorf("watch output = %q", stdout.String())
	}
}

func TestWatchCancellationDuringRunRecordsCanceledCycle(t *testing.T) {
	ca := testpki.NewCA(t, "watch active cancellation test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("watched", addr, ""))
	dbPath := filepath.Join(dir, "watch.db")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &cancelAfterWriter{cancel: cancel, trigger: "Run 1/3"}
	var stderr bytes.Buffer
	code, err := watch(ctx, []string{
		"-profiles", profilePath, "-runs", "3", "-interval", "1h", "-db", dbPath,
	}, stdout, &stderr)
	if err != nil || code != exitPolicy {
		t.Fatalf("watch exit = %d, err=%v, stdout=%q, stderr=%q", code, err, stdout.String(), stderr.String())
	}
	if strings.Count(stdout.String(), "Run ") != 1 || !strings.Contains(stdout.String(), "watch stopped: canceled") {
		t.Errorf("watch output = %q", stdout.String())
	}

	store, err := history.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.History("watched", 1)
	closeErr := store.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("read canceled history: %v; close: %v", err, closeErr)
	}
	if len(entries) != 1 || entries[0].Result.Observation.Error == nil ||
		entries[0].Result.Observation.Error.Kind != "canceled" {
		t.Fatalf("canceled cycle history = %+v", entries)
	}
}

type startedWriter struct{ ready chan string }

func (w startedWriter) Write(p []byte) (int, error) {
	w.ready <- string(p)
	return len(p), nil
}

func TestServeHistoryCommandServesReadOnlyAPIAndShutsDown(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "history.db")
	store, err := history.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	checkRun := report.New("profiles/api.yaml", time.Now().UTC(), []report.Result{{
		Endpoint: "api", Decision: policy.Pass, Findings: []policy.Finding{},
		Observation: probe.Observation{
			Endpoint: "api", Address: "api.example:443", ServerName: "api.example",
		},
	}})
	if err := store.Record(&checkRun); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{
			"serve-history", "-db", dbPath, "-listen", "127.0.0.1:0",
		}, startedWriter{ready: ready}, &stderr)
	}()
	var line string
	select {
	case line = <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("history API did not start")
	}
	baseURL := strings.TrimSpace(strings.TrimPrefix(line, "History API listening at "))
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		cancel()
		t.Fatalf("server address = %q, error=%v", baseURL, err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	var response *http.Response
	deadline := time.Now().Add(4 * time.Second)
	for {
		response, err = client.Get(baseURL + "/api/v1/history?limit=1")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var body struct {
		APIVersion int               `json:"api_version"`
		Items      []json.RawMessage `json:"items"`
	}
	decodeErr := json.NewDecoder(response.Body).Decode(&body)
	closeErr := response.Body.Close()
	if decodeErr != nil || closeErr != nil || response.StatusCode != http.StatusOK ||
		body.APIVersion != 1 || len(body.Items) != 1 {
		cancel()
		t.Fatalf("API response: status=%d body=%+v decode=%v close=%v", response.StatusCode, body, decodeErr, closeErr)
	}
	cancel()
	select {
	case code := <-done:
		if code != exitPass {
			t.Fatalf("serve-history exit = %d, stderr=%q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("history API did not shut down")
	}
}

func TestValidateMakesNoConnections(t *testing.T) {
	ca := testpki.NewCA(t, "cli test CA")
	dir := labDir(t, ca)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	profilePath := writeProfile(t, dir, endpointYAML("lab", ln.Addr().String(),
		"    client_certificate: {cert_file: client.pem, key_file: client-key.pem}\n"))

	code, stdout, stderr := runCLI("validate", "-profiles", profilePath)
	if code != exitPass || !strings.Contains(stdout, "valid, 1 endpoint(s)") {
		t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Errorf("validate opened %d connection(s)", n)
	}
}

func TestUsageAndConfigurationErrors(t *testing.T) {
	ca := testpki.NewCA(t, "cli test CA")
	dir := labDir(t, ca)
	missingCA := writeProfile(t, t.TempDir(), endpointYAML("lab", "127.0.0.1:1", ""))
	unknownField := writeProfile(t, dir, endpointYAML("lab", "127.0.0.1:1", "    extra: true\n"))

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no command", nil, "Usage:"},
		{"unknown command", []string{"probe"}, `unknown command "probe"`},
		{"missing profiles flag", []string{"check"}, "-profiles is required"},
		{"missing history database", []string{"history"}, "history: -db is required"},
		{"history database absent", []string{"history", "-db", filepath.Join(dir, "absent.db")}, "history database:"},
		{"missing serve-history database", []string{"serve-history"}, "serve-history: -db is required"},
		{"serve-history database absent", []string{"serve-history", "-db", filepath.Join(dir, "absent.db")}, "stat history database:"},
		{"watch requires profile", []string{"watch", "-runs", "1"}, "watch: -profiles is required"},
		{"watch requires a bound", []string{"watch", "-profiles", "profile.yaml"}, "watch: -runs must be from 1"},
		{"watch rejects excessive runs", []string{"watch", "-profiles", "profile.yaml", "-runs", "1001"}, "watch: -runs must be from 1"},
		{"watch interval minimum", []string{"watch", "-profiles", "profile.yaml", "-runs", "1", "-interval", "500ms"}, "watch: -interval"},
		{"watch interval maximum", []string{"watch", "-profiles", "profile.yaml", "-runs", "1", "-interval", "2h"}, "watch: -interval"},
		{"watch concurrency minimum", []string{"watch", "-profiles", "profile.yaml", "-runs", "1", "-concurrency", "0"}, "watch: -concurrency"},
		{"check concurrency maximum", []string{"check", "-profiles", "profile.yaml", "-concurrency", "33"}, "check: -concurrency"},
		{"check duplicate report path", []string{"check", "-profiles", "profile.yaml", "-report", filepath.Join(dir, "same"), "-junit", filepath.Join(dir, ".", "same")}, "outputs must use different files"},
		{"check report cannot overwrite profile", []string{"check", "-profiles", "profile.yaml", "-report", filepath.Join(".", "profile.yaml")}, "must not overwrite -profiles"},
		{"check report cannot overwrite database", []string{"check", "-profiles", "profile.yaml", "-db", filepath.Join(dir, "history.db"), "-report", filepath.Join(dir, ".", "history.db")}, "must not overwrite -db"},
		{"check multiple stdout reports", []string{"check", "-profiles", "profile.yaml", "-report", "-", "-sarif", "-"}, "at most one report format may write to stdout"},
		{"positional argument", []string{"validate", "-profiles", unknownField, "extra"}, "unexpected arguments"},
		{"strict profile", []string{"check", "-profiles", unknownField}, "field extra not found"},
		{"missing trust material", []string{"check", "-profiles", missingCA}, "endpoint lab: read ca_file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(tt.args...)
			if code != exitError {
				t.Errorf("exit = %d, want %d", code, exitError)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr missing %q:\n%s", tt.want, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
		})
	}

	if code, stdout, _ := runCLI("help"); code != exitPass || !strings.Contains(stdout, "Exit codes") {
		t.Errorf("help exit = %d", code)
	}
}

func TestReportWriteFailureIsAnError(t *testing.T) {
	ca := testpki.NewCA(t, "cli test CA")
	dir := labDir(t, ca)
	addr := serve(t, ca.Localhost(time.Time{}), nil)
	profilePath := writeProfile(t, dir, endpointYAML("ok", addr, ""))
	code, _, stderr := runCLI("check", "-profiles", profilePath, "-report", filepath.Join(dir, "missing", "r.json"))
	if code != exitError || !strings.Contains(stderr, "create report") {
		t.Fatalf("exit = %d, stderr = %q", code, stderr)
	}
}
