package history

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

func testRun(at time.Time, version, fingerprint string) report.Report {
	result := report.Result{
		Endpoint: "api",
		Decision: policy.Pass,
		Observation: probe.Observation{
			Endpoint:  "api",
			StartedAt: at,
			TLS: &probe.TLSState{
				Version: version,
				VerifiedChain: []probe.Certificate{
					{SHA256: fingerprint},
				},
			},
		},
	}
	if version == "" {
		result.Observation.TLS = nil
		result.Observation.Error = &probe.Failure{Stage: probe.StageConnect, Kind: probe.KindNetwork}
		result.Decision = policy.Fail
	}
	return report.New("profile.yaml", at, []report.Result{result})
}

func replicaRun(at time.Time, replicas map[string]string) report.Report {
	observations := make([]probe.ReplicaObservation, 0, len(replicas))
	for address, fingerprint := range replicas {
		observations = append(observations, probe.ReplicaObservation{
			Address: address,
			TLS: &probe.TLSState{Version: "1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
				VerifiedChain: []probe.Certificate{{SHA256: fingerprint}}},
		})
	}
	return report.New("profile.yaml", at, []report.Result{{
		Endpoint: "replicas", Decision: policy.Pass, Observation: probe.Observation{
			Endpoint: "replicas", Address: "replicas.example:443", ServerName: "replicas.example",
			StartedAt: at, Replicas: observations,
		},
	}})
}

func TestRecordReportsPerReplicaDrift(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "replica-history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	first := replicaRun(at, map[string]string{"127.0.0.1:443": "leaf-a", "127.0.0.2:443": "leaf-a"})
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}
	second := replicaRun(at.Add(time.Minute), map[string]string{"127.0.0.1:443": "leaf-b", "127.0.0.3:443": "leaf-a"})
	if err := store.Record(&second); err != nil {
		t.Fatal(err)
	}
	drift := second.Results[0].Drift
	if drift == nil || !drift.ComparedWith.Equal(at) || len(drift.Replicas) != 3 ||
		second.Results[0].Decision != policy.Fail || second.Summary.Failed != 1 {
		t.Fatalf("replica drift = %+v, result = %+v, summary = %+v", drift, second.Results[0], second.Summary)
	}
	want := map[string]string{
		"127.0.0.1:443": report.DriftLeafCertificate,
		"127.0.0.2:443": report.DriftReplicaRemoved,
		"127.0.0.3:443": report.DriftReplicaAdded,
	}
	for _, replica := range drift.Replicas {
		if len(replica.Changes) != 1 || replica.Changes[0].Field != want[replica.Address] {
			t.Errorf("replica drift = %+v", replica)
		}
	}
	entries, err := store.History("replicas", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Result.Drift == nil || len(entries[0].Result.Drift.Replicas) != 3 {
		t.Fatalf("persisted replica drift = %+v", entries)
	}
}

func TestRunResultsReturnsOneSnapshotInEndpointOrder(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "run-results.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	run := report.New("profile.yaml", at, []report.Result{
		{Endpoint: "z-endpoint", Decision: policy.Pass, Observation: probe.Observation{Endpoint: "z-endpoint", StartedAt: at}},
		{Endpoint: "a-endpoint", Decision: policy.Pass, Observation: probe.Observation{Endpoint: "a-endpoint", StartedAt: at}},
	})
	if err := store.Record(&run); err != nil {
		t.Fatal(err)
	}
	recent, err := store.History("", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 2 || recent[0].RunID != recent[1].RunID {
		t.Fatalf("recent entries = %+v", recent)
	}
	entries, err := store.RunResults(recent[0].RunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Result.Endpoint != "a-endpoint" ||
		entries[1].Result.Endpoint != "z-endpoint" || entries[0].Profile != "profile.yaml" {
		t.Fatalf("run entries = %+v", entries)
	}
	if _, err := store.RunResults(9999); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("missing run error = %v", err)
	}
}

func TestFailedReplicaDoesNotReplaceVerifiedDriftBaseline(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "replica-baseline.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	first := replicaRun(at, map[string]string{"127.0.0.1:443": "leaf-a"})
	first.Results[0].Observation.Replicas = append(first.Results[0].Observation.Replicas, probe.ReplicaObservation{
		Address: "127.0.0.2:443", Error: &probe.Failure{Stage: probe.StageHandshake, Kind: probe.KindUnknownAuthority},
	})
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}
	second := replicaRun(at.Add(time.Minute), map[string]string{"127.0.0.1:443": "leaf-a"})
	if err := store.Record(&second); err != nil {
		t.Fatal(err)
	}
	if second.Results[0].Drift == nil || len(second.Results[0].Drift.Replicas) != 0 ||
		second.Results[0].Decision != policy.Pass {
		t.Fatalf("failed replica replaced history baseline: %+v", second.Results[0])
	}
}

func TestFailedSPIFFEReplicaDoesNotReplaceVerifiedDriftBaseline(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "replica-spiffe-baseline.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

	first := replicaRun(at, map[string]string{"127.0.0.1:443": "leaf-a"})
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}
	failed := replicaRun(at.Add(time.Minute), map[string]string{"127.0.0.1:443": "leaf-unmatched"})
	failed.Results[0].Observation.Replicas[0].TLS.SPIFFEIdentity = &probe.SPIFFEIdentity{
		Mode: "spiffe_id", Expected: "spiffe://prod.example.org/ns/payments/sa/checkout",
		Matched: false,
	}
	if err := store.Record(&failed); err != nil {
		t.Fatal(err)
	}
	recovered := replicaRun(at.Add(2*time.Minute), map[string]string{"127.0.0.1:443": "leaf-b"})
	if err := store.Record(&recovered); err != nil {
		t.Fatal(err)
	}
	drift := recovered.Results[0].Drift
	if drift == nil || !drift.ComparedWith.Equal(at) || len(drift.Replicas) != 1 ||
		len(drift.Replicas[0].Changes) != 1 ||
		drift.Replicas[0].Changes[0].Field != report.DriftLeafCertificate ||
		drift.Replicas[0].Changes[0].Previous != "leaf-a" ||
		drift.Replicas[0].Changes[0].Current != "leaf-b" {
		t.Fatalf("drift after failed SPIFFE replica = %+v", drift)
	}
}

func TestReplicaBaselineSurvivesPartialFailure(t *testing.T) {
	for _, tt := range []struct {
		name        string
		currentLeaf string
		spiffe      bool
	}{
		{"stable after timeout", "leaf-a", false},
		{"rotated after timeout", "leaf-changed", false},
		{"rotated after SPIFFE mismatch", "leaf-changed", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store, err := Open(filepath.Join(t.TempDir(), "history.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
			first := replicaRun(at, map[string]string{"127.0.0.1:443": "leaf-a", "127.0.0.2:443": "leaf-b"})
			if err := store.Record(&first); err != nil {
				t.Fatal(err)
			}
			failed := replicaRun(at.Add(time.Minute), map[string]string{"127.0.0.2:443": "leaf-b"})
			failedReplica := probe.ReplicaObservation{Address: "127.0.0.1:443", Error: &probe.Failure{Stage: probe.StageConnect, Kind: probe.KindTimeout}}
			if tt.spiffe {
				failedReplica.TLS = &probe.TLSState{Version: "1.3", VerifiedChain: []probe.Certificate{{SHA256: "unmatched"}},
					SPIFFEIdentity: &probe.SPIFFEIdentity{Matched: false}}
			}
			failed.Results[0].Observation.Replicas = append(failed.Results[0].Observation.Replicas, failedReplica)
			if err := store.Record(&failed); err != nil {
				t.Fatal(err)
			}
			recovered := replicaRun(at.Add(2*time.Minute), map[string]string{"127.0.0.1:443": tt.currentLeaf, "127.0.0.2:443": "leaf-b"})
			if err := store.Record(&recovered); err != nil {
				t.Fatal(err)
			}
			drift := recovered.Results[0].Drift
			if drift == nil {
				t.Fatal("missing replica drift comparison")
			}
			if tt.currentLeaf == "leaf-a" {
				if len(drift.Replicas) != 0 || recovered.Results[0].Decision != policy.Pass {
					t.Fatalf("stable recovery reported drift: %+v", recovered.Results[0])
				}
			} else if len(drift.Replicas) != 1 || drift.Replicas[0].Address != "127.0.0.1:443" ||
				len(drift.Replicas[0].Changes) != 1 ||
				drift.Replicas[0].Changes[0].Field != report.DriftLeafCertificate ||
				drift.Replicas[0].Changes[0].Previous != "leaf-a" ||
				drift.Replicas[0].Changes[0].Current != tt.currentLeaf {
				t.Fatalf("recovered certificate drift = %+v", drift)
			}
		})
	}
}

func TestReplicaBaselineSurvivesEmptyResolution(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	first := replicaRun(at, map[string]string{"127.0.0.1:443": "leaf-a", "127.0.0.2:443": "leaf-b"})
	failed := replicaRun(at.Add(time.Minute), nil)
	failed.Results[0].Decision = policy.Fail
	failed.Results[0].Observation.Error = &probe.Failure{Stage: probe.StageConnect, Kind: probe.KindDNS}
	recovered := replicaRun(at.Add(2*time.Minute), map[string]string{"127.0.0.1:443": "leaf-a", "127.0.0.2:443": "leaf-b"})
	for _, run := range []*report.Report{&first, &failed, &recovered} {
		if err := store.Record(run); err != nil {
			t.Fatal(err)
		}
	}
	if drift := recovered.Results[0].Drift; drift == nil || !drift.ComparedWith.Equal(at) ||
		len(drift.Replicas) != 0 || recovered.Results[0].Decision != policy.Pass {
		t.Fatalf("stable recovery reported drift: %+v", recovered.Results[0])
	}
}

func TestReplicaReadditionAfterRemovalIsNotComparedWithOldCertificate(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	runs := []report.Report{
		replicaRun(at, map[string]string{"127.0.0.1:443": "old", "127.0.0.2:443": "other"}),
		replicaRun(at.Add(time.Minute), map[string]string{"127.0.0.2:443": "other"}),
		replicaRun(at.Add(2*time.Minute), map[string]string{"127.0.0.2:443": "other"}),
		replicaRun(at.Add(3*time.Minute), map[string]string{"127.0.0.1:443": "new", "127.0.0.2:443": "other"}),
	}
	runs[2].Results[0].Observation.Replicas = append(runs[2].Results[0].Observation.Replicas,
		probe.ReplicaObservation{Address: "127.0.0.1:443", Error: &probe.Failure{Stage: probe.StageConnect, Kind: probe.KindTimeout}})
	for i := range runs {
		if err := store.Record(&runs[i]); err != nil {
			t.Fatal(err)
		}
	}
	drift := runs[3].Results[0].Drift
	if drift == nil || len(drift.Replicas) != 1 || drift.Replicas[0].Address != "127.0.0.1:443" ||
		len(drift.Replicas[0].Changes) != 1 || drift.Replicas[0].Changes[0].Field != report.DriftReplicaAdded {
		t.Fatalf("compared a re-added replica against a stale certificate: %+v", drift)
	}
}

func TestRecordPersistsHistoryAndReportsDrift(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	firstAt := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	first := testRun(firstAt, "1.3", "leaf-a")
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}
	if first.Results[0].Drift != nil {
		t.Fatalf("first observation has drift: %+v", first.Results[0].Drift)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	secondAt := firstAt.Add(time.Minute)
	second := testRun(secondAt, "1.2", "leaf-b")
	if err := store.Record(&second); err != nil {
		t.Fatal(err)
	}
	drift := second.Results[0].Drift
	if drift == nil || !drift.ComparedWith.Equal(firstAt) || len(drift.Changes) != 2 {
		t.Fatalf("drift = %+v", drift)
	}
	if drift.Changes[0] != (report.DriftChange{Field: "tls_version", Previous: "1.3", Current: "1.2"}) ||
		drift.Changes[1] != (report.DriftChange{Field: "leaf_certificate_sha256", Previous: "leaf-a", Current: "leaf-b"}) {
		t.Errorf("changes = %+v", drift.Changes)
	}

	third := testRun(secondAt.Add(time.Minute), "1.2", "leaf-b")
	if err := store.Record(&third); err != nil {
		t.Fatal(err)
	}
	if third.Results[0].Drift == nil || len(third.Results[0].Drift.Changes) != 0 {
		t.Errorf("unchanged observation drift = %+v", third.Results[0].Drift)
	}

	entries, err := store.History("api", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Result.Drift == nil || len(entries[0].Result.Drift.Changes) != 0 ||
		len(entries[1].Result.Drift.Changes) != 2 {
		t.Fatalf("history = %+v", entries)
	}
}

func TestFailedObservationDoesNotReplaceDriftBaseline(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	first := testRun(at, "1.3", "leaf-a")
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}
	failed := testRun(at.Add(time.Minute), "", "")
	if err := store.Record(&failed); err != nil {
		t.Fatal(err)
	}
	recovered := testRun(at.Add(2*time.Minute), "1.3", "leaf-b")
	if err := store.Record(&recovered); err != nil {
		t.Fatal(err)
	}
	drift := recovered.Results[0].Drift
	if drift == nil || !drift.ComparedWith.Equal(at) || len(drift.Changes) != 1 ||
		drift.Changes[0].Field != "leaf_certificate_sha256" {
		t.Fatalf("drift after failed check = %+v", drift)
	}
}

func TestSPIFFEIdentityMismatchDoesNotReplaceVerifiedBaseline(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	first := testRun(at, "1.3", "leaf-a")
	if err := store.Record(&first); err != nil {
		t.Fatal(err)
	}

	mismatch := testRun(at.Add(time.Minute), "1.3", "leaf-mismatch")
	mismatch.Results[0].Observation.TLS.SPIFFEIdentity = &probe.SPIFFEIdentity{
		Mode: "spiffe_id", Expected: "spiffe://prod.example.org/ns/payments/sa/checkout",
		Matched: false,
	}
	mismatch.Results[0].Observation.Error = &probe.Failure{
		Stage: probe.StageIdentity, Kind: probe.KindSPIFFEIdentity,
		Message: "SPIFFE ID mismatch",
	}
	mismatch.Results[0].Decision = policy.Fail
	if err := store.Record(&mismatch); err != nil {
		t.Fatal(err)
	}

	recovered := testRun(at.Add(2*time.Minute), "1.3", "leaf-b")
	if err := store.Record(&recovered); err != nil {
		t.Fatal(err)
	}
	drift := recovered.Results[0].Drift
	if drift == nil || !drift.ComparedWith.Equal(at) || len(drift.Changes) != 1 ||
		drift.Changes[0].Field != "leaf_certificate_sha256" ||
		drift.Changes[0].Previous != "leaf-a" || drift.Changes[0].Current != "leaf-b" {
		t.Fatalf("drift after SPIFFE identity mismatch = %+v", drift)
	}
}

func TestHistoryRejectsInvalidLimits(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, limit := range []int{0, -1, maxLimit + 1} {
		if _, err := store.History("", limit); err == nil {
			t.Errorf("History(limit=%d) succeeded", limit)
		}
	}
}

func TestRecordRollsBackIncompleteRun(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	run := testRun(at, "1.3", "leaf-a")
	run.Results = append(run.Results, run.Results[0])
	if err := store.Record(&run); err == nil {
		t.Fatal("Record accepted duplicate endpoint rows")
	}
	entries, err := store.History("", maxLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("partial run persisted: %+v", entries)
	}
}

func TestHistoryPageUsesStableFilterBoundCursor(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 3; i++ {
		run := testRun(at.Add(time.Duration(i)*time.Minute), "1.3", "leaf")
		run.Results[0].Observation.Address = "api.example:443"
		run.Results[0].Observation.ServerName = "api.example"
		if err := store.Record(&run); err != nil {
			t.Fatal(err)
		}
	}
	filter := Filter{Endpoint: "api", Address: "api.example:443", ServerName: "api.example"}
	first, err := store.HistoryPage(context.Background(), filter, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Entries) != 1 || first.NextCursor == "" || first.Entries[0].RunID != 3 ||
		first.Entries[0].Profile != "profile.yaml" || first.Entries[0].CheckID == 0 {
		t.Fatalf("first page = %+v", first)
	}
	newer := testRun(at.Add(4*time.Minute), "1.3", "leaf")
	newer.Results[0].Observation.Address = "api.example:443"
	newer.Results[0].Observation.ServerName = "api.example"
	if err := store.Record(&newer); err != nil {
		t.Fatal(err)
	}
	second, err := store.HistoryPage(context.Background(), filter, 2, first.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Entries) != 2 || second.Entries[0].RunID != 2 || second.Entries[1].RunID != 1 ||
		second.NextCursor != "" {
		t.Fatalf("second page = %+v", second)
	}
	if _, err := store.HistoryPage(context.Background(), Filter{Endpoint: "other"}, 1, first.NextCursor); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("cursor with different filters error = %v", err)
	}
}

func TestOpenReadOnlyDoesNotCreateOrWriteDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history with spaces.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	run := testRun(time.Now().UTC(), "1.3", "leaf")
	if err := writer.Record(&run); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	page, err := reader.HistoryPage(context.Background(), Filter{}, 10, "")
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("read-only history = %+v, error=%v", page, err)
	}
	if err := reader.Record(&run); err == nil {
		t.Fatal("Record succeeded on a read-only database")
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	missing := filepath.Join(t.TempDir(), "missing.db")
	if _, err := OpenReadOnly(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenReadOnly(missing) error = %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only open created database: stat error = %v", err)
	}
}

func TestOpenReadOnlyRejectsUnsupportedSchemaWithoutMigrating(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(path); err == nil {
		t.Fatal("OpenReadOnly accepted an unsupported schema")
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 99 {
		t.Errorf("schema version changed to %d", version)
	}
}
