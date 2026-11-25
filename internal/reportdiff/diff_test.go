package reportdiff

import (
	"testing"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

func TestCompareReportsRegressionsRecoveriesRotationAndTLSShifts(t *testing.T) {
	before := []report.Result{
		diffResult("regressed", policy.Pass, "leaf-a", "1.3", "TLS_AES_128_GCM_SHA256"),
		diffResult("recovered", policy.Fail, "leaf-b", "1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
	}
	after := []report.Result{
		diffResult("regressed", policy.Fail, "leaf-b", "1.2", "TLS_AES_128_GCM_SHA256"),
		diffResult("recovered", policy.Pass, "leaf-b", "1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
	}
	doc, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Regressions != 1 || doc.Recoveries != 1 || len(doc.Changes) != 4 {
		t.Fatalf("diff = %+v", doc)
	}
	wantKinds := map[string]int{
		Regression: 1, Recovery: 1, CertificateRotation: 1, TLSParameterShift: 1,
	}
	for _, change := range doc.Changes {
		wantKinds[change.Kind]--
	}
	for kind, remaining := range wantKinds {
		if remaining != 0 {
			t.Errorf("%s count remaining = %d; diff = %+v", kind, remaining, doc.Changes)
		}
	}
}

func TestCompareReportsPerReplicaEvidenceAndEndpointChanges(t *testing.T) {
	before := []report.Result{{
		Endpoint: "replicas", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "replicas", Replicas: []probe.ReplicaObservation{
				{Address: "127.0.0.1:443", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a"}}}},
				{Address: "127.0.0.2:443", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a"}}}},
			},
		},
	}}
	after := []report.Result{{
		Endpoint: "replicas", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "replicas", Replicas: []probe.ReplicaObservation{
				{Address: "127.0.0.1:443", TLS: &probe.TLSState{Version: "1.2", VerifiedChain: []probe.Certificate{{SHA256: "leaf-b"}}}},
				{Address: "127.0.0.3:443", TLS: &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a"}}}},
			},
		},
	}}
	doc, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Regressions != 0 || len(doc.Changes) != 4 {
		t.Fatalf("replica diff = %+v", doc)
	}
	wanted := map[string]int{CertificateRotation: 1, TLSParameterShift: 1, ReplicaRemoved: 1, ReplicaAdded: 1}
	for _, change := range doc.Changes {
		wanted[change.Kind]--
	}
	for kind, count := range wanted {
		if count != 0 {
			t.Errorf("missing %s; diff = %+v", kind, doc.Changes)
		}
	}
}

func TestCompareReportsTreatsNewFailedEndpointAsRegression(t *testing.T) {
	doc, err := Compare(nil, []report.Result{diffResult("new", policy.Fail, "", "", "")})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Regressions != 1 || len(doc.Changes) != 1 || doc.Changes[0].Kind != Regression {
		t.Fatalf("new endpoint diff = %+v", doc)
	}
}

func TestCompareDoesNotCallFailedReplicaRemoved(t *testing.T) {
	before := []report.Result{{
		Endpoint: "replicas", Decision: policy.Pass, Observation: probe.Observation{
			Replicas: []probe.ReplicaObservation{{
				Address: "127.0.0.1:443", TLS: &probe.TLSState{Version: "1.3"},
			}},
		},
	}}
	after := []report.Result{{
		Endpoint: "replicas", Decision: policy.Fail, Observation: probe.Observation{
			Replicas: []probe.ReplicaObservation{{
				Address: "127.0.0.1:443", Error: &probe.Failure{Stage: probe.StageHandshake},
			}},
		},
	}}
	doc, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Regressions != 1 || len(doc.Changes) != 1 || doc.Changes[0].Kind != Regression {
		t.Fatalf("failed replica diff = %+v", doc)
	}
}

func TestCompareRejectsDuplicateAndEmptyEndpointNames(t *testing.T) {
	for _, results := range [][]report.Result{
		{{Endpoint: "duplicate"}, {Endpoint: "duplicate"}},
		{{Endpoint: ""}},
	} {
		if _, err := Compare(results, nil); err == nil {
			t.Errorf("Compare(%+v, nil) unexpectedly succeeded", results)
		}
	}
}

func diffResult(name string, decision policy.Status, fingerprint, version, cipher string) report.Result {
	result := report.Result{Endpoint: name, Decision: decision}
	if version != "" {
		result.Observation.TLS = &probe.TLSState{
			Version: version, CipherSuite: cipher,
			VerifiedChain: []probe.Certificate{{SHA256: fingerprint}},
		}
	}
	return result
}
