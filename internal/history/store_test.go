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
