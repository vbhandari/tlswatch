package history

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/report"
)

// MonitorOptions bounds run retention and enables notifications for one sink.
type MonitorOptions struct {
	RetainSince time.Time
	MaxRuns     int
	Notify      bool
	SinkID      string
}

// MonitorEvent is a versioned notification. One event can report both a
// decision transition and newly detected evidence drift.
type MonitorEvent struct {
	Version  int           `json:"version"`
	ID       string        `json:"id"`
	Time     time.Time     `json:"time"`
	Profile  string        `json:"profile"`
	Endpoint string        `json:"endpoint"`
	Previous policy.Status `json:"previous_decision"`
	Current  policy.Status `json:"current_decision"`
	Types    []string      `json:"types"`
	Drift    *report.Drift `json:"drift,omitempty"`
}

type PendingEvent struct {
	ID      string
	SinkID  string
	Payload []byte
}

// RecordMonitor records a cycle, its transition events and retention in one
// transaction. First observations establish a baseline without notifying.
func (s *Store) RecordMonitor(run *report.Report, options MonitorOptions) error {
	if options.MaxRuns < 1 {
		return errors.New("monitor max runs must be positive")
	}
	if options.Notify && options.SinkID == "" {
		return errors.New("monitor notification sink ID is required")
	}
	return s.record(run, &options)
}

func enqueueTransition(tx *sql.Tx, run *report.Report, result *report.Result, previous policy.Status, sinkID string) error {
	if previous != policy.Pass && previous != policy.Fail {
		return nil
	}
	var types []string
	if previous != result.Decision && (result.Decision == policy.Pass || result.Decision == policy.Fail) {
		types = append(types, "decision")
	}
	drift := result.Drift
	if drift != nil && (len(drift.Changes) > 0 || len(drift.Replicas) > 0) {
		types = append(types, "drift")
	} else {
		drift = nil
	}
	if len(types) == 0 {
		return nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("generate event ID: %w", err)
	}
	event := MonitorEvent{
		Version: 1, ID: hex.EncodeToString(id[:]), Time: run.GeneratedAt,
		Profile: run.Profile, Endpoint: result.Endpoint, Previous: previous,
		Current: result.Decision, Types: types, Drift: drift,
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	_, err = tx.Exec("INSERT INTO monitor_outbox(event_id, sink_id, profile, payload) VALUES(?, ?, ?, ?)", event.ID, sinkID, run.Profile, payload)
	return err
}

func pruneRuns(tx *sql.Tx, currentRunID int64, profile string, options MonitorOptions) error {
	if !options.RetainSince.IsZero() {
		if _, err := tx.Exec(`DELETE FROM check_runs WHERE profile = ? AND id != ? AND julianday(generated_at) < julianday(?)`,
			profile, currentRunID, options.RetainSince.UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("prune expired history runs: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM check_runs WHERE profile = ? AND id NOT IN
		(SELECT id FROM check_runs WHERE profile = ? ORDER BY id DESC LIMIT ?)`, profile, profile, options.MaxRuns); err != nil {
		return fmt.Errorf("prune excess history runs: %w", err)
	}
	return nil
}

// PendingMonitorEvent returns the oldest undelivered event, or nil if empty.
func (s *Store) PendingMonitorEvent(profile string) (*PendingEvent, error) {
	var event PendingEvent
	err := s.db.QueryRow("SELECT event_id, sink_id, payload FROM monitor_outbox WHERE profile = ? ORDER BY id LIMIT 1", profile).
		Scan(&event.ID, &event.SinkID, &event.Payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pending monitor event: %w", err)
	}
	return &event, nil
}

// AcknowledgeMonitorEvent removes an event only after successful delivery.
func (s *Store) AcknowledgeMonitorEvent(id string) error {
	res, err := s.db.Exec("DELETE FROM monitor_outbox WHERE event_id = ?", id)
	if err != nil {
		return fmt.Errorf("acknowledge monitor event: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("count acknowledged monitor events: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("monitor event %s was not pending", id)
	}
	return nil
}
