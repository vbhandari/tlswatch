package history

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
)

func TestMonitorMigratesVersion3History(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v3.db")
	createV1(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range migrations[1:3] {
		for _, statement := range step {
			if _, err := db.Exec(statement); err != nil {
				db.Close()
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 3"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if userVersion(t, path) != schemaVersion {
		t.Fatal("version 3 history was not migrated")
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("migrated outbox = %+v, %v", pending, err)
	}
}

func TestMonitorTransitionsAndOutboxSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	opts := MonitorOptions{MaxRuns: 2, Notify: true, SinkID: "sink"}
	first := testRun(at, "1.3", "leaf-a")
	if err := store.RecordMonitor(&first, opts); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("first run event = %+v, %v", pending, err)
	}
	failed := testRun(at.Add(time.Minute), "", "")
	if err := store.RecordMonitor(&failed, opts); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pending, err := store.PendingMonitorEvent("profile.yaml")
	if err != nil || pending == nil || pending.SinkID != "sink" {
		t.Fatalf("pending event = %+v, %v", pending, err)
	}
	if other, err := store.PendingMonitorEvent("another-profile.yaml"); err != nil || other != nil {
		t.Fatalf("another profile received an event: %+v, %v", other, err)
	}
	var event MonitorEvent
	if err := json.Unmarshal(pending.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.ID != pending.ID || event.Endpoint != "api" || event.Previous != policy.Pass ||
		event.Current != policy.Fail || len(event.Types) != 1 || event.Types[0] != "decision" {
		t.Fatalf("event = %+v", event)
	}
	if err := store.AcknowledgeMonitorEvent(pending.ID); err != nil {
		t.Fatal(err)
	}
	stillFailed := testRun(at.Add(2*time.Minute), "", "")
	if err := store.RecordMonitor(&stillFailed, opts); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("repeated failure event = %+v, %v", pending, err)
	}
	recovered := testRun(at.Add(3*time.Minute), "1.3", "leaf-b")
	if err := store.RecordMonitor(&recovered, opts); err != nil {
		t.Fatal(err)
	}
	pending, err = store.PendingMonitorEvent("profile.yaml")
	if err != nil || pending == nil {
		t.Fatalf("recovery event = %+v, %v", pending, err)
	}
	if err := json.Unmarshal(pending.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.Previous != policy.Fail || event.Current != policy.Pass {
		t.Fatalf("recovery event = %+v", event)
	}
	var runs, checks int
	if err := store.db.QueryRow("SELECT count(*) FROM check_runs").Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("SELECT count(*) FROM endpoint_checks").Scan(&checks); err != nil {
		t.Fatal(err)
	}
	if runs != 2 || checks != 2 {
		t.Fatalf("retention: runs=%d checks=%d", runs, checks)
	}
}

func TestMonitorDriftAndAtomicRollback(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	opts := MonitorOptions{MaxRuns: 10, Notify: true, SinkID: "sink"}
	first := testRun(at, "1.3", "leaf-a")
	if err := store.RecordMonitor(&first, opts); err != nil {
		t.Fatal(err)
	}
	changed := testRun(at.Add(time.Minute), "1.3", "leaf-b")
	if err := store.RecordMonitor(&changed, opts); err != nil {
		t.Fatal(err)
	}
	pending, err := store.PendingMonitorEvent("profile.yaml")
	if err != nil || pending == nil {
		t.Fatalf("drift event = %+v, %v", pending, err)
	}
	var event MonitorEvent
	if err := json.Unmarshal(pending.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if len(event.Types) != 1 || event.Types[0] != "drift" || event.Drift == nil || len(event.Drift.Changes) != 1 {
		t.Fatalf("drift event = %+v", event)
	}
	if err := store.AcknowledgeMonitorEvent(event.ID); err != nil {
		t.Fatal(err)
	}
	invalid := testRun(at.Add(2*time.Minute), "", "")
	invalid.Results = append(invalid.Results, invalid.Results[0])
	if err := store.RecordMonitor(&invalid, opts); err == nil {
		t.Fatal("duplicate endpoint run unexpectedly committed")
	}
	if pending, err := store.PendingMonitorEvent("profile.yaml"); err != nil || pending != nil {
		t.Fatalf("event survived rolled-back run: %+v, %v", pending, err)
	}
	var runs int
	if err := store.db.QueryRow("SELECT count(*) FROM check_runs").Scan(&runs); err != nil || runs != 2 {
		t.Fatalf("run count after rollback = %d, %v", runs, err)
	}
}

func TestMonitorAgeRetentionKeepsCurrentRun(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	old := testRun(at.Add(-48*time.Hour), "1.3", "a")
	if err := store.Record(&old); err != nil {
		t.Fatal(err)
	}
	other := testRun(at.Add(-48*time.Hour), "1.3", "other")
	other.Profile = "other-profile.yaml"
	if err := store.Record(&other); err != nil {
		t.Fatal(err)
	}
	current := testRun(at, "1.3", "b")
	if err := store.RecordMonitor(&current, MonitorOptions{MaxRuns: 5, RetainSince: at.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var runs, checks int
	if err := store.db.QueryRow("SELECT count(*) FROM check_runs").Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("SELECT count(*) FROM endpoint_checks").Scan(&checks); err != nil {
		t.Fatal(err)
	}
	if runs != 2 || checks != 2 {
		t.Fatalf("age retention runs=%d checks=%d", runs, checks)
	}
}

func TestMonitorRetentionWithEmptyCycle(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	first := testRun(at, "1.3", "a")
	if err := store.RecordMonitor(&first, MonitorOptions{MaxRuns: 1}); err != nil {
		t.Fatal(err)
	}
	empty := testRun(at.Add(time.Minute), "1.3", "a")
	empty.Results = nil
	if err := store.RecordMonitor(&empty, MonitorOptions{MaxRuns: 1}); err != nil {
		t.Fatal(err)
	}
	var runs, checks int
	if err := store.db.QueryRow("SELECT count(*) FROM check_runs").Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow("SELECT count(*) FROM endpoint_checks").Scan(&checks); err != nil {
		t.Fatal(err)
	}
	if runs != 1 || checks != 0 {
		t.Fatalf("empty cycle retention: runs=%d checks=%d", runs, checks)
	}
}
