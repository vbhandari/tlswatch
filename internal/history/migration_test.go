package history

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

func chainRun(at time.Time, leaf, spki, issuer string) report.Report {
	run := testRun(at, "1.3", leaf)
	chain := &run.Results[0].Observation.TLS.VerifiedChain
	(*chain)[0].SPKISHA256 = spki
	if issuer != "" {
		*chain = append(*chain, probe.Certificate{SHA256: issuer})
	}
	return run
}

func record(t *testing.T, store *Store, run report.Report) []report.DriftChange {
	t.Helper()
	if err := store.Record(&run); err != nil {
		t.Fatal(err)
	}
	if run.Results[0].Drift == nil {
		return nil
	}
	return run.Results[0].Drift.Changes
}

func fields(changes []report.DriftChange) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		out = append(out, c.Field)
	}
	return out
}

func TestRecordReportsKeyAndIssuerDrift(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	record(t, store, chainRun(at, "leaf-a", "key-1", "mid-a"))

	steps := []struct {
		name              string
		leaf, spki, issue string
		want              []string
	}{
		{"renewed with the same key", "leaf-b", "key-1", "mid-a", []string{report.DriftLeafCertificate}},
		{"rotated key", "leaf-c", "key-2", "mid-a", []string{report.DriftLeafCertificate, report.DriftLeafSPKI}},
		{"new intermediate", "leaf-d", "key-2", "mid-b", []string{report.DriftLeafCertificate, report.DriftIssuer}},
		{"directly trusted leaf has no issuer", "leaf-d", "key-2", "", []string{}},
	}
	for i, step := range steps {
		got := fields(record(t, store, chainRun(at.Add(time.Duration(i+1)*time.Minute), step.leaf, step.spki, step.issue)))
		if len(got) != len(step.want) {
			t.Fatalf("%s: drift fields = %v, want %v", step.name, got, step.want)
		}
		for j := range got {
			if got[j] != step.want[j] {
				t.Errorf("%s: drift fields = %v, want %v", step.name, got, step.want)
			}
		}
	}
}

func TestRecordReportsHandshakeDrift(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "handshake.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

	first := testRun(at, "1.3", "leaf")
	first.Results[0].Observation.TLS.CipherSuite = "TLS_AES_128_GCM_SHA256"
	first.Results[0].Observation.TLS.KeyExchangeGroup = "X25519"
	if got := fields(record(t, store, first)); len(got) != 0 {
		t.Fatalf("first observation drift = %v", got)
	}

	second := testRun(at.Add(time.Minute), "1.3", "leaf")
	second.Results[0].Observation.TLS.CipherSuite = "TLS_AES_256_GCM_SHA384"
	second.Results[0].Observation.TLS.ALPN = "h2"
	second.Results[0].Observation.TLS.KeyExchangeGroup = "P-256"
	got := fields(record(t, store, second))
	want := []string{report.DriftCipherSuite, report.DriftALPN, report.DriftKeyExchangeGroup}
	if len(got) != len(want) {
		t.Fatalf("handshake drift fields = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("handshake drift fields = %v, want %v", got, want)
		}
	}
	if changes := second.Results[0].Drift.Changes; changes[1].Previous != "" || changes[1].Current != "h2" {
		t.Errorf("empty ALPN transition = %+v", changes[1])
	}
}

// createV1 builds a database exactly as a schema-1 build left it.
func createV1(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statements := append(append([]string{}, migrations[0]...),
		`INSERT INTO check_runs(id, generated_at, profile) VALUES(1, '2026-11-22T12:00:00Z', 'profile.yaml')`,
		`INSERT INTO endpoint_checks(run_id, endpoint, address, server_name, checked_at, decision, tls_version, leaf_sha256, result_json)
		 VALUES(1, 'api', '', '', '2026-11-22T12:00:00Z', 'pass', '1.3', 'leaf-a', '{"endpoint":"api","decision":"pass","findings":[],"observation":{}}')`,
		`PRAGMA user_version = 1`,
	)
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

func userVersion(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVersion1DatabaseIsReadableAndMigrates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	createV1(t, path)

	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatalf("OpenReadOnly(v1): %v", err)
	}
	page, err := reader.HistoryPage(context.Background(), Filter{}, 10, "")
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("v1 history = %+v, error=%v", page, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, path); v != 1 {
		t.Fatalf("read-only open changed schema to %d", v)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open(v1): %v", err)
	}
	defer store.Close()
	if v := userVersion(t, path); v != schemaVersion {
		t.Fatalf("schema after migration = %d", v)
	}
	// The v1 baseline has no SPKI or issuer evidence, so only real changes show.
	at := time.Date(2026, 11, 22, 13, 0, 0, 0, time.UTC)
	if got := record(t, store, chainRun(at, "leaf-a", "key-1", "mid-a")); len(got) != 0 {
		t.Errorf("drift against v1 baseline = %+v", got)
	}
	if got := fields(record(t, store, chainRun(at.Add(time.Minute), "leaf-a", "key-2", "mid-a"))); len(got) != 1 || got[0] != report.DriftLeafSPKI {
		t.Errorf("drift after migration = %v", got)
	}
}

func TestVersion2DatabaseMigratesWithoutFalseHandshakeDrift(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	createV1(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range migrations[1] {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 2"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	page, readErr := reader.HistoryPage(context.Background(), Filter{}, 10, "")
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || len(page.Entries) != 1 {
		t.Fatalf("read-only v2 history = %+v, read=%v, close=%v", page, readErr, closeErr)
	}
	if v := userVersion(t, path); v != 2 {
		t.Fatalf("read-only open changed schema to %d", v)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if v := userVersion(t, path); v != schemaVersion {
		t.Fatalf("schema after migration = %d", v)
	}
	at := time.Date(2026, 11, 22, 13, 0, 0, 0, time.UTC)
	first := chainRun(at, "leaf-a", "key-1", "mid-a")
	first.Results[0].Observation.TLS.CipherSuite = "TLS_AES_128_GCM_SHA256"
	first.Results[0].Observation.TLS.KeyExchangeGroup = "X25519"
	if got := record(t, store, first); first.Results[0].Drift == nil || len(got) != 0 {
		t.Fatalf("drift against v2 baseline = %+v", first.Results[0].Drift)
	}

	second := chainRun(at.Add(time.Minute), "leaf-a", "key-1", "mid-a")
	second.Results[0].Observation.TLS.CipherSuite = "TLS_AES_256_GCM_SHA384"
	second.Results[0].Observation.TLS.ALPN = "h2"
	second.Results[0].Observation.TLS.KeyExchangeGroup = "P-256"
	got := fields(record(t, store, second))
	want := []string{report.DriftCipherSuite, report.DriftALPN, report.DriftKeyExchangeGroup}
	if len(got) != len(want) {
		t.Fatalf("drift after migration = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("drift after migration = %v, want %v", got, want)
		}
	}
}

func TestVersion4DatabaseMigratesProfileRunIndex(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v4.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range migrations[:schemaVersion-1] {
		for _, statement := range step {
			if _, err := db.Exec(statement); err != nil {
				db.Close()
				t.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion-1)); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open(v4): %v", err)
	}
	defer store.Close()
	if version := userVersion(t, path); version != schemaVersion {
		t.Fatalf("schema after migration = %d, want %d", version, schemaVersion)
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var definition string
	if err := db.QueryRow("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?",
		"check_runs_profile_id").Scan(&definition); err != nil {
		t.Fatalf("read profile run index: %v", err)
	}
	if !strings.Contains(definition, "ON check_runs(profile, id DESC)") {
		t.Fatalf("profile run index definition = %q", definition)
	}
}
