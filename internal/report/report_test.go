package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
)

func sample() Report {
	at := time.Date(2026, 11, 22, 18, 0, 0, 0, time.FixedZone("CST", -6*3600))
	return New(filepath.Join("profiles", "lab.yaml"), at, []Result{
		{Endpoint: "ok", Decision: policy.Pass, Observation: probe.Observation{TLS: &probe.TLSState{Version: "1.3"}}},
		{Endpoint: "bad", Decision: policy.Fail, Findings: []policy.Finding{{Rule: "server_verified", Status: policy.Fail}},
			Observation: probe.Observation{Error: &probe.Failure{Stage: "handshake", Kind: "unknown_authority"}}},
	})
}

func TestReportJSONShape(t *testing.T) {
	r := sample()
	if r.Passed() {
		t.Error("Passed() = true with a failing endpoint")
	}
	var buf bytes.Buffer
	if err := r.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SchemaVersion int     `json:"schema_version"`
		GeneratedAt   string  `json:"generated_at"`
		Profile       string  `json:"profile"`
		Summary       Summary `json:"summary"`
		Results       []struct {
			Endpoint    string         `json:"endpoint"`
			Decision    string         `json:"decision"`
			Observation map[string]any `json:"observation"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != SchemaVersion || doc.GeneratedAt != "2026-11-23T00:00:00Z" || doc.Profile != "profiles/lab.yaml" {
		t.Errorf("header = %+v", doc)
	}
	if doc.Summary != (Summary{Endpoints: 2, Passed: 1, Failed: 1}) {
		t.Errorf("summary = %+v", doc.Summary)
	}
	if _, ok := doc.Results[0].Observation["error"]; ok {
		t.Error("passing observation has an error field")
	}
	if _, ok := doc.Results[1].Observation["tls"]; ok {
		t.Error("failed handshake has a tls field")
	}
	if doc.Results[1].Decision != "fail" {
		t.Errorf("decision = %q", doc.Results[1].Decision)
	}
}

func TestNewNormalizesProfilePath(t *testing.T) {
	got := New("./examples/lab.yaml", time.Now(), nil).Profile
	if got != "examples/lab.yaml" {
		t.Fatalf("profile path = %q", got)
	}
	if got := New("", time.Now(), nil).Profile; got != "" {
		t.Fatalf("empty profile path = %q", got)
	}
}

func TestReportIncludesSPIFFEEvidence(t *testing.T) {
	const identity = "spiffe://prod.example.org/ns/payments/sa/checkout"
	r := New("profile.yaml", time.Now(), []Result{{
		Endpoint: "api", Decision: policy.Pass,
		Observation: probe.Observation{TLS: &probe.TLSState{
			Version:       "1.3",
			VerifiedChain: []probe.Certificate{{URISANs: []string{identity}}},
			SPIFFEIdentity: &probe.SPIFFEIdentity{
				Mode: "spiffe_id", Expected: identity, MatchedURI: identity, Matched: true,
			},
		}},
	}})
	var buf bytes.Buffer
	if err := r.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SchemaVersion int `json:"schema_version"`
		Results       []struct {
			Observation struct {
				TLS struct {
					SPIFFEIdentity probe.SPIFFEIdentity `json:"spiffe_identity"`
					VerifiedChain  []probe.Certificate  `json:"verified_chain"`
				} `json:"tls"`
			} `json:"observation"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	tls := doc.Results[0].Observation.TLS
	if doc.SchemaVersion != SchemaVersion || tls.SPIFFEIdentity.MatchedURI != identity ||
		len(tls.VerifiedChain) != 1 || len(tls.VerifiedChain[0].URISANs) != 1 ||
		tls.VerifiedChain[0].URISANs[0] != identity {
		t.Fatalf("SPIFFE report evidence = %+v (schema %d)", tls, doc.SchemaVersion)
	}
}

func TestWriteFileReplacesWithoutLeavingTemporaries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sample().WriteFile(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !json.Valid(data) {
		t.Fatalf("report invalid: %v %q", err, data)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("directory has %d entries, want only the report", len(entries))
	}
	if err := sample().WriteFile(filepath.Join(dir, "missing", "r.json")); err == nil {
		t.Error("WriteFile into a missing directory succeeded")
	}
}
