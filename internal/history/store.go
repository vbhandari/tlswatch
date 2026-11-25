// Package history stores completed checks in a local SQLite database.
package history

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
	_ "modernc.org/sqlite"
)

const (
	schemaVersion = 5
	// minReadVersion is the oldest schema the read-only API can query.
	minReadVersion = 1
	maxLimit       = 1000
	maxCursorSize  = 256
)

var ErrInvalidCursor = errors.New("invalid history cursor")
var ErrRunNotFound = errors.New("history run not found")

// Store owns a SQLite connection pool configured for a local single-user CLI.
type Store struct {
	db *sql.DB
}

// Reader is the query-only history interface used by HTTP handlers.
type Reader interface {
	HistoryPage(context.Context, Filter, int, string) (Page, error)
}

// Filter selects endpoint checks in a history query.
type Filter struct {
	Endpoint   string
	Address    string
	ServerName string
}

// Page contains a result page and an optional cursor for the next page.
type Page struct {
	Entries    []Entry
	NextCursor string
}

// Entry is one stored endpoint result.
type Entry struct {
	CheckID   int64
	RunID     int64
	Profile   string
	CheckedAt time.Time
	Result    report.Result
}

// Open opens or creates a history database and initializes its schema.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path must not be empty")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open history database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db}
	if err := store.initialize(); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			return nil, errors.Join(err, fmt.Errorf("close history database: %w", closeErr))
		}
		return nil, err
	}
	return store, nil
}

// OpenReadOnly opens an existing, supported database without creating or
// migrating it. SQLite enforces read-only mode for every connection.
func OpenReadOnly(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path must not be empty")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve history database path: %w", err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return nil, fmt.Errorf("stat history database: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("history database path must be a regular file")
	}
	db, err := sql.Open("sqlite", readOnlyDSN(absolute))
	if err != nil {
		return nil, fmt.Errorf("open history database read-only: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	store := &Store{db: db}
	if err := store.checkReadOnlySchema(); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			return nil, errors.Join(err, fmt.Errorf("close history database: %w", closeErr))
		}
		return nil, err
	}
	return store, nil
}

func readOnlyDSN(path string) string {
	uriPath := filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	query := u.Query()
	query.Set("mode", "ro")
	query.Add("_pragma", "query_only(1)")
	query.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = query.Encode()
	return u.String()
}

func (s *Store) checkReadOnlySchema() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("open history database read-only: %w", err)
	}
	var version int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read history schema version: %w", err)
	}
	if version < minReadVersion || version > schemaVersion {
		return fmt.Errorf("history schema version %d is unsupported; expected %d to %d", version, minReadVersion, schemaVersion)
	}
	for _, table := range []string{"check_runs", "endpoint_checks"} {
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			return fmt.Errorf("verify history table %s: %w", table, err)
		}
	}
	return nil
}

// Close releases the database connection.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close history database: %w", err)
	}
	return nil
}

func (s *Store) initialize() error {
	if _, err := s.db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		return fmt.Errorf("configure history database: %w", err)
	}
	if _, err := s.db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return fmt.Errorf("configure history database: %w", err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read history schema version: %w", err)
	}
	if version > schemaVersion {
		return fmt.Errorf("history schema version %d is newer than supported version %d", version, schemaVersion)
	}
	if version == schemaVersion {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin history schema migration: %w", err)
	}
	defer tx.Rollback()
	for _, step := range migrations[version:] {
		for _, statement := range step {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("migrate history schema from version %d: %w", version, err)
			}
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("set history schema version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit history schema: %w", err)
	}
	return nil
}

// migrations[n] upgrades a database from schema version n to n+1.
var migrations = [][]string{
	{
		`CREATE TABLE check_runs (
			id INTEGER PRIMARY KEY,
			generated_at TEXT NOT NULL,
			profile TEXT NOT NULL
		)`,
		`CREATE TABLE endpoint_checks (
			id INTEGER PRIMARY KEY,
			run_id INTEGER NOT NULL REFERENCES check_runs(id) ON DELETE CASCADE,
			endpoint TEXT NOT NULL,
			address TEXT NOT NULL,
			server_name TEXT NOT NULL,
			checked_at TEXT NOT NULL,
			decision TEXT NOT NULL,
			tls_version TEXT NOT NULL,
			leaf_sha256 TEXT NOT NULL,
			result_json TEXT NOT NULL,
			UNIQUE (run_id, endpoint)
		)`,
		`CREATE INDEX endpoint_checks_history
			ON endpoint_checks(endpoint, address, server_name, id DESC)`,
	},
	{
		// Rows recorded before version 2 keep empty values, which never drift.
		`ALTER TABLE endpoint_checks ADD COLUMN leaf_spki_sha256 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE endpoint_checks ADD COLUMN issuer_sha256 TEXT NOT NULL DEFAULT ''`,
	},
	{
		// NULL distinguishes older rows from a recorded empty ALPN or group.
		`ALTER TABLE endpoint_checks ADD COLUMN cipher_suite TEXT`,
		`ALTER TABLE endpoint_checks ADD COLUMN alpn TEXT`,
		`ALTER TABLE endpoint_checks ADD COLUMN key_exchange_group TEXT`,
	},
	{
		`CREATE TABLE monitor_outbox (
			id INTEGER PRIMARY KEY,
			event_id TEXT NOT NULL UNIQUE,
			sink_id TEXT NOT NULL,
			profile TEXT NOT NULL,
			payload BLOB NOT NULL
		)`,
	},
	{
		`CREATE INDEX check_runs_profile_id
			ON check_runs(profile, id DESC)`,
	},
}

// Record adds a complete check run atomically and attaches drift against each
// endpoint's previous verified TLS observation.
func (s *Store) Record(run *report.Report) error {
	return s.record(run, nil)
}

func (s *Store) record(run *report.Report, monitor *MonitorOptions) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin history record: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.Exec(
		"INSERT INTO check_runs(generated_at, profile) VALUES(?, ?)",
		run.GeneratedAt.UTC().Format(time.RFC3339Nano), run.Profile,
	)
	if err != nil {
		return fmt.Errorf("insert history run: %w", err)
	}
	runID, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("read history run id: %w", err)
	}

	for i := range run.Results {
		result := &run.Results[i]
		var previous policy.Status
		if monitor != nil && monitor.Notify {
			err := tx.QueryRow(`SELECT e.decision FROM endpoint_checks e
				JOIN check_runs r ON r.id = e.run_id
				WHERE r.profile = ? AND e.endpoint = ? AND e.address = ? AND e.server_name = ?
				ORDER BY e.id DESC LIMIT 1`, run.Profile, result.Endpoint,
				result.Observation.Address, result.Observation.ServerName).Scan(&previous)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("read previous decision for %s: %w", result.Endpoint, err)
			}
		}
		ev := verifiedEvidence(result.Observation)
		if ev.version != "" && ev.leaf != "" {
			if err := comparePrevious(tx, result, ev); err != nil {
				return fmt.Errorf("compare endpoint %s history: %w", result.Endpoint, err)
			}
		}
		if len(result.Observation.Replicas) > 0 {
			if err := compareReplicaPrevious(tx, result); err != nil {
				return fmt.Errorf("compare endpoint %s replica history: %w", result.Endpoint, err)
			}
		}
		if monitor != nil && monitor.Notify {
			if err := enqueueTransition(tx, run, result, previous, monitor.SinkID); err != nil {
				return fmt.Errorf("enqueue endpoint %s transition: %w", result.Endpoint, err)
			}
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return fmt.Errorf("encode endpoint %s history: %w", result.Endpoint, err)
		}
		_, err = tx.Exec(
			`INSERT INTO endpoint_checks
			(run_id, endpoint, address, server_name, checked_at, decision,
			 tls_version, leaf_sha256, leaf_spki_sha256, issuer_sha256,
			 cipher_suite, alpn, key_exchange_group, result_json)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			runID, result.Endpoint, result.Observation.Address, result.Observation.ServerName,
			result.Observation.StartedAt.UTC().Format(time.RFC3339Nano), result.Decision,
			ev.version, ev.leaf, ev.leafSPKI, ev.issuer,
			nullableString(ev.cipherSuite), nullableString(ev.alpn), nullableString(ev.keyExchangeGroup), string(encoded),
		)
		if err != nil {
			return fmt.Errorf("insert endpoint %s history: %w", result.Endpoint, err)
		}
	}
	run.Summary = report.Summary{Endpoints: len(run.Results)}
	for _, result := range run.Results {
		if result.Decision == policy.Pass {
			run.Summary.Passed++
		} else {
			run.Summary.Failed++
		}
	}
	if monitor != nil {
		if err := pruneRuns(tx, runID, run.Profile, *monitor); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit history run: %w", err)
	}
	return nil
}

func compareReplicaPrevious(tx *sql.Tx, result *report.Result) error {
	rows, err := tx.Query(
		`SELECT checked_at, result_json FROM endpoint_checks
		 WHERE endpoint = ? AND address = ? AND server_name = ?
		 ORDER BY id DESC`,
		result.Endpoint, result.Observation.Address, result.Observation.ServerName,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	var (
		at         time.Time
		old        map[string]probe.ReplicaObservation
		unresolved map[string]bool
		added      = make(map[string]bool)
	)
	for rows.Next() {
		var checkedAt, encoded string
		if err := rows.Scan(&checkedAt, &encoded); err != nil {
			return err
		}
		var previous report.Result
		if err := json.Unmarshal([]byte(encoded), &previous); err != nil {
			return fmt.Errorf("decode previous endpoint result: %w", err)
		}
		previousReplicas := make(map[string]probe.ReplicaObservation)
		hasVerified := false
		for _, replica := range previous.Observation.Replicas {
			previousReplicas[replica.Address] = replica
			evidence := verifiedReplicaEvidence(replica)
			if evidence.version != "" && evidence.leaf != "" {
				hasVerified = true
			}
		}
		if !hasVerified {
			continue
		}
		if old == nil {
			at, err = time.Parse(time.RFC3339Nano, checkedAt)
			if err != nil {
				return fmt.Errorf("parse previous timestamp: %w", err)
			}
			old = previousReplicas
			unresolved = make(map[string]bool)
			for address, replica := range old {
				evidence := verifiedReplicaEvidence(replica)
				if evidence.version == "" || evidence.leaf == "" {
					unresolved[address] = true
				}
			}
		} else {
			for address := range unresolved {
				replica, present := previousReplicas[address]
				if !present {
					added[address] = true
					delete(unresolved, address)
					continue
				}
				evidence := verifiedReplicaEvidence(replica)
				if evidence.version != "" && evidence.leaf != "" {
					old[address] = replica
					delete(unresolved, address)
				}
			}
		}
		if len(unresolved) == 0 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if old == nil {
		return nil
	}
	observed := make(map[string]bool, len(result.Observation.Replicas))
	drift := &report.Drift{ComparedWith: at, Changes: []report.DriftChange{}, Replicas: []report.ReplicaDrift{}}
	for _, replica := range result.Observation.Replicas {
		observed[replica.Address] = true
		currentEvidence := verifiedReplicaEvidence(replica)
		if currentEvidence.version == "" || currentEvidence.leaf == "" {
			continue
		}
		prior, ok := old[replica.Address]
		if !ok {
			drift.Replicas = append(drift.Replicas, report.ReplicaDrift{
				Address: replica.Address,
				Changes: []report.DriftChange{{Field: report.DriftReplicaAdded, Current: replica.Address}},
			})
			continue
		}
		previousEvidence := verifiedReplicaEvidence(prior)
		if previousEvidence.version == "" || previousEvidence.leaf == "" {
			if added[replica.Address] {
				drift.Replicas = append(drift.Replicas, report.ReplicaDrift{
					Address: replica.Address,
					Changes: []report.DriftChange{{Field: report.DriftReplicaAdded, Current: replica.Address}},
				})
			}
			continue
		}
		changes := compareEvidence(previousEvidence, currentEvidence)
		if len(changes) > 0 {
			drift.Replicas = append(drift.Replicas, report.ReplicaDrift{Address: replica.Address, Changes: changes})
		}
	}
	for address, prior := range old {
		evidence := verifiedReplicaEvidence(prior)
		if !observed[address] && evidence.version != "" && evidence.leaf != "" {
			drift.Replicas = append(drift.Replicas, report.ReplicaDrift{
				Address: address,
				Changes: []report.DriftChange{{Field: report.DriftReplicaRemoved, Previous: address}},
			})
		}
	}
	sort.Slice(drift.Replicas, func(i, j int) bool { return drift.Replicas[i].Address < drift.Replicas[j].Address })
	result.Drift = drift
	if len(drift.Replicas) > 0 {
		message := fmt.Sprintf("%d replica address(es) changed since the previous check", len(drift.Replicas))
		found := false
		for i := range result.Findings {
			if result.Findings[i].Rule == policy.RuleReplicaConsistency {
				result.Findings[i].Status = policy.Fail
				result.Findings[i].Message += "; " + message
				found = true
				break
			}
		}
		if !found {
			result.Findings = append(result.Findings, policy.Finding{
				Rule: policy.RuleReplicaConsistency, Status: policy.Fail, Message: message,
			})
		}
		result.Decision = policy.Fail
	}
	return nil
}

func verifiedReplicaEvidence(replica probe.ReplicaObservation) evidence {
	if replica.TLS == nil || len(replica.TLS.VerifiedChain) == 0 ||
		replica.TLS.SPIFFEIdentity != nil && !replica.TLS.SPIFFEIdentity.Matched {
		return evidence{}
	}
	chain := replica.TLS.VerifiedChain
	ev := evidence{
		version: replica.TLS.Version, leaf: chain[0].SHA256, leafSPKI: chain[0].SPKISHA256,
		cipherSuite: stringPointer(replica.TLS.CipherSuite), alpn: stringPointer(replica.TLS.ALPN),
		keyExchangeGroup: stringPointer(replica.TLS.KeyExchangeGroup),
	}
	if len(chain) > 1 {
		ev.issuer = chain[1].SHA256
	}
	return ev
}

func compareEvidence(previous, current evidence) []report.DriftChange {
	var changes []report.DriftChange
	for _, field := range []struct {
		name              string
		previous, current string
		optional          bool
	}{
		{report.DriftTLSVersion, previous.version, current.version, false},
		{report.DriftLeafCertificate, previous.leaf, current.leaf, false},
		{report.DriftLeafSPKI, previous.leafSPKI, current.leafSPKI, true},
		{report.DriftIssuer, previous.issuer, current.issuer, true},
	} {
		if field.optional && (field.previous == "" || field.current == "") {
			continue
		}
		if field.previous != field.current {
			changes = append(changes, report.DriftChange{Field: field.name, Previous: field.previous, Current: field.current})
		}
	}
	for _, field := range []struct {
		name              string
		previous, current *string
	}{
		{report.DriftCipherSuite, previous.cipherSuite, current.cipherSuite},
		{report.DriftALPN, previous.alpn, current.alpn},
		{report.DriftKeyExchangeGroup, previous.keyExchangeGroup, current.keyExchangeGroup},
	} {
		if field.previous != nil && field.current != nil && *field.previous != *field.current {
			changes = append(changes, report.DriftChange{Field: field.name, Previous: *field.previous, Current: *field.current})
		}
	}
	return changes
}

func comparePrevious(tx *sql.Tx, result *report.Result, current evidence) error {
	var checkedAt string
	var previous evidence
	var previousCipher, previousALPN, previousGroup sql.NullString
	err := tx.QueryRow(
		`SELECT checked_at, tls_version, leaf_sha256, leaf_spki_sha256, issuer_sha256,
		        cipher_suite, alpn, key_exchange_group FROM endpoint_checks
		 WHERE endpoint = ? AND address = ? AND server_name = ?
		   AND tls_version <> '' AND leaf_sha256 <> ''
		 ORDER BY id DESC LIMIT 1`,
		result.Endpoint, result.Observation.Address, result.Observation.ServerName,
	).Scan(&checkedAt, &previous.version, &previous.leaf, &previous.leafSPKI, &previous.issuer,
		&previousCipher, &previousALPN, &previousGroup)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	previous.cipherSuite = nullStringPointer(previousCipher)
	previous.alpn = nullStringPointer(previousALPN)
	previous.keyExchangeGroup = nullStringPointer(previousGroup)
	at, err := time.Parse(time.RFC3339Nano, checkedAt)
	if err != nil {
		return fmt.Errorf("parse previous timestamp: %w", err)
	}
	drift := &report.Drift{ComparedWith: at, Changes: []report.DriftChange{}}
	for _, field := range []struct {
		name              string
		previous, current string
		optional          bool
	}{
		{report.DriftTLSVersion, previous.version, current.version, false},
		{report.DriftLeafCertificate, previous.leaf, current.leaf, false},
		{report.DriftLeafSPKI, previous.leafSPKI, current.leafSPKI, true},
		{report.DriftIssuer, previous.issuer, current.issuer, true},
	} {
		// Optional evidence may be absent in older rows or for directly
		// trusted leaves; absence is not a change.
		if field.optional && (field.previous == "" || field.current == "") {
			continue
		}
		if field.previous != field.current {
			drift.Changes = append(drift.Changes, report.DriftChange{
				Field: field.name, Previous: field.previous, Current: field.current,
			})
		}
	}
	for _, field := range []struct {
		name              string
		previous, current *string
	}{
		{report.DriftCipherSuite, previous.cipherSuite, current.cipherSuite},
		{report.DriftALPN, previous.alpn, current.alpn},
		{report.DriftKeyExchangeGroup, previous.keyExchangeGroup, current.keyExchangeGroup},
	} {
		if field.previous != nil && field.current != nil && *field.previous != *field.current {
			drift.Changes = append(drift.Changes, report.DriftChange{
				Field: field.name, Previous: *field.previous, Current: *field.current,
			})
		}
	}
	result.Drift = drift
	return nil
}

// History returns up to limit newest results, optionally filtered by endpoint.
func (s *Store) History(endpoint string, limit int) ([]Entry, error) {
	page, err := s.HistoryPage(context.Background(), Filter{Endpoint: endpoint}, limit, "")
	if err != nil {
		return nil, err
	}
	return page.Entries, nil
}

// RunResults returns every endpoint result for a stored run in endpoint order.
func (s *Store) RunResults(runID int64) ([]Entry, error) {
	if runID < 1 {
		return nil, errors.New("history run ID must be positive")
	}
	var profile string
	if err := s.db.QueryRow("SELECT profile FROM check_runs WHERE id = ?", runID).Scan(&profile); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: %d", ErrRunNotFound, runID)
		}
		return nil, fmt.Errorf("query history run %d: %w", runID, err)
	}
	rows, err := s.db.Query(
		`SELECT id, checked_at, result_json FROM endpoint_checks
		 WHERE run_id = ? ORDER BY endpoint ASC`, runID,
	)
	if err != nil {
		return nil, fmt.Errorf("query history run %d results: %w", runID, err)
	}
	defer rows.Close()
	entries := make([]Entry, 0)
	for rows.Next() {
		var entry Entry
		var checkedAt, encoded string
		if err := rows.Scan(&entry.CheckID, &checkedAt, &encoded); err != nil {
			return nil, fmt.Errorf("read history run %d result: %w", runID, err)
		}
		entry.RunID = runID
		entry.Profile = profile
		if entry.CheckedAt, err = time.Parse(time.RFC3339Nano, checkedAt); err != nil {
			return nil, fmt.Errorf("parse history run %d timestamp: %w", runID, err)
		}
		if err := json.Unmarshal([]byte(encoded), &entry.Result); err != nil {
			return nil, fmt.Errorf("decode history run %d result: %w", runID, err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read history run %d results: %w", runID, err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close history run %d results: %w", runID, err)
	}
	return entries, nil
}

// HistoryPage returns the newest matching rows, using an opaque cursor for
// stable keyset pagination.
func (s *Store) HistoryPage(ctx context.Context, filter Filter, limit int, cursor string) (Page, error) {
	if ctx == nil {
		return Page{}, errors.New("history query context is required")
	}
	if limit < 1 || limit > maxLimit {
		return Page{}, fmt.Errorf("history limit must be from 1 to %d", maxLimit)
	}
	filterHash, err := filterHash(filter)
	if err != nil {
		return Page{}, fmt.Errorf("encode history filter: %w", err)
	}
	var beforeID int64
	if cursor != "" {
		beforeID, err = decodeCursor(cursor, filterHash)
		if err != nil {
			return Page{}, err
		}
	}
	query := `SELECT c.id, c.run_id, r.profile, c.checked_at, c.result_json
		FROM endpoint_checks c
		JOIN check_runs r ON r.id = c.run_id
		WHERE 1 = 1`
	args := make([]any, 0, 5)
	for _, field := range []struct {
		column string
		value  string
	}{
		{"endpoint", filter.Endpoint},
		{"address", filter.Address},
		{"server_name", filter.ServerName},
	} {
		if field.value != "" {
			query += " AND c." + field.column + " = ?"
			args = append(args, field.value)
		}
	}
	if beforeID > 0 {
		query += " AND c.id < ?"
		args = append(args, beforeID)
	}
	query += " ORDER BY c.id DESC LIMIT ?"
	args = append(args, limit+1)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return Page{}, fmt.Errorf("query history: %w", err)
	}
	defer rows.Close()
	var entries []Entry
	hasMore := false
	for rows.Next() {
		var entry Entry
		var checkedAt, encoded string
		if err := rows.Scan(&entry.CheckID, &entry.RunID, &entry.Profile, &checkedAt, &encoded); err != nil {
			return Page{}, fmt.Errorf("read history row: %w", err)
		}
		if len(entries) == limit {
			hasMore = true
			break
		}
		if entry.CheckedAt, err = time.Parse(time.RFC3339Nano, checkedAt); err != nil {
			return Page{}, fmt.Errorf("parse history timestamp: %w", err)
		}
		if err := json.Unmarshal([]byte(encoded), &entry.Result); err != nil {
			return Page{}, fmt.Errorf("decode history result: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return Page{}, fmt.Errorf("read history rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return Page{}, fmt.Errorf("close history rows: %w", err)
	}
	if entries == nil {
		entries = []Entry{}
	}
	page := Page{Entries: entries}
	if hasMore {
		page.NextCursor = encodeCursor(page.Entries[len(page.Entries)-1].CheckID, filterHash)
	}
	return page, nil
}

func filterHash(filter Filter) (string, error) {
	encoded, err := json.Marshal(filter)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func encodeCursor(beforeID int64, filterHash string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("v1.%d.%s", beforeID, filterHash)))
}

func decodeCursor(cursor, filterHash string) (int64, error) {
	invalid := func(reason string) (int64, error) {
		return 0, fmt.Errorf("%w: %s", ErrInvalidCursor, reason)
	}
	if len(cursor) > maxCursorSize {
		return invalid("too long")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return invalid("malformed encoding")
	}
	parts := strings.Split(string(decoded), ".")
	if len(parts) != 3 || parts[0] != "v1" || parts[2] != filterHash {
		return invalid("version or filters do not match")
	}
	beforeID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || beforeID < 1 {
		return invalid("invalid position")
	}
	return beforeID, nil
}

// evidence is the per-check TLS identity compared across runs.
type evidence struct {
	version, leaf, leafSPKI, issuer     string
	cipherSuite, alpn, keyExchangeGroup *string
}

func verifiedEvidence(obs probe.Observation) evidence {
	if obs.TLS == nil || len(obs.TLS.VerifiedChain) == 0 ||
		obs.TLS.SPIFFEIdentity != nil && !obs.TLS.SPIFFEIdentity.Matched {
		return evidence{}
	}
	chain := obs.TLS.VerifiedChain
	ev := evidence{
		version: obs.TLS.Version, leaf: chain[0].SHA256, leafSPKI: chain[0].SPKISHA256,
		cipherSuite: stringPointer(obs.TLS.CipherSuite), alpn: stringPointer(obs.TLS.ALPN),
		keyExchangeGroup: stringPointer(obs.TLS.KeyExchangeGroup),
	}
	if len(chain) > 1 {
		ev.issuer = chain[1].SHA256
	}
	return ev
}

func stringPointer(value string) *string { return &value }

func nullableString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullStringPointer(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	return stringPointer(value.String)
}
