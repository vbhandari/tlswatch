// Package report renders observations and policy results as versioned JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
)

// SchemaVersion changes whenever the report shape or a field's meaning changes.
// Version 8 adds handshake byte counts and post-quantum evidence.
const SchemaVersion = 8

// Report is the top-level JSON document.
type Report struct {
	SchemaVersion int       `json:"schema_version"`
	Tool          string    `json:"tool"`
	GeneratedAt   time.Time `json:"generated_at"`
	Profile       string    `json:"profile"`
	Summary       Summary   `json:"summary"`
	Results       []Result  `json:"results"`
}

// Summary counts endpoint decisions.
type Summary struct {
	Endpoints int `json:"endpoints"`
	Passed    int `json:"passed"`
	Failed    int `json:"failed"`
}

// Result keeps the policy decision next to, but separate from, the evidence.
type Result struct {
	Endpoint    string            `json:"endpoint"`
	Decision    policy.Status     `json:"decision"`
	Findings    []policy.Finding  `json:"findings"`
	Observation probe.Observation `json:"observation"`
	Drift       *Drift            `json:"drift,omitempty"`
}

// Drift compares verified TLS evidence with the previous verified observation
// for this endpoint. A non-nil Drift with no changes means evidence was stable.
type Drift struct {
	ComparedWith time.Time      `json:"compared_with"`
	Changes      []DriftChange  `json:"changes"`
	Replicas     []ReplicaDrift `json:"replicas,omitempty"`
}

// ReplicaDrift compares one resolved IP with its previous observation.
type ReplicaDrift struct {
	Address string        `json:"address"`
	Changes []DriftChange `json:"changes"`
}

// DriftChange describes one changed observation field.
type DriftChange struct {
	Field    string `json:"field"`
	Previous string `json:"previous"`
	Current  string `json:"current"`
}

// Drift field names, stable for report consumers.
const (
	DriftTLSVersion       = "tls_version"
	DriftLeafCertificate  = "leaf_certificate_sha256"
	DriftLeafSPKI         = "leaf_spki_sha256"
	DriftIssuer           = "issuer_sha256"
	DriftCipherSuite      = "cipher_suite"
	DriftALPN             = "alpn"
	DriftKeyExchangeGroup = "key_exchange_group"
	DriftReplicaAdded     = "replica_added"
	DriftReplicaRemoved   = "replica_removed"
)

// New builds a report and its summary.
func New(profilePath string, generatedAt time.Time, results []Result) Report {
	if profilePath != "" {
		profilePath = filepath.Clean(profilePath)
	}
	r := Report{
		SchemaVersion: SchemaVersion,
		Tool:          "tlswatch",
		GeneratedAt:   generatedAt.UTC(),
		Profile:       filepath.ToSlash(profilePath),
		Results:       results,
	}
	if r.Results == nil {
		r.Results = []Result{}
	}
	for _, res := range results {
		r.Summary.Endpoints++
		if res.Decision == policy.Pass {
			r.Summary.Passed++
		} else {
			r.Summary.Failed++
		}
	}
	return r
}

// Passed reports whether every endpoint passed.
func (r Report) Passed() bool { return r.Summary.Failed == 0 }

// Encode writes indented JSON.
func (r Report) Encode(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteFile writes the report via a temporary file and rename, so readers
// never observe a partially written report.
func (r Report) WriteFile(path string) error {
	return writeAtomic(path, "report", r.Encode)
}

func writeAtomic(path, label string, encode func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tlswatch-"+label+"-*")
	if err != nil {
		return fmt.Errorf("create %s: %w", label, err)
	}
	defer os.Remove(tmp.Name())
	if err := encode(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", label, err)
	}
	return nil
}
