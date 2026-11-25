package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/monitor"
	"github.com/vbhandari/tlswatch/internal/runner"
)

func monitorCommand(ctx context.Context, args []string, stdout, stderr io.Writer, reload <-chan os.Signal) (code int, err error) {
	flags := flag.NewFlagSet("monitor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profiles", "", "endpoint profile YAML file (required)")
	databasePath := flags.String("db", "", "SQLite history database (required)")
	interval := flags.Duration("interval", time.Minute, "delay between completed cycles (1s-1h)")
	jitter := flags.Float64("jitter", 0.1, "random interval fraction (0 to 0.5)")
	concurrency := flags.Int("concurrency", defaultConcurrency, "maximum simultaneous endpoint checks (1-32)")
	retainDays := flags.Int("retain-days", 0, "delete runs older than this many days (0 disables age pruning)")
	maxRuns := flags.Int("max-runs", 1000, "maximum retained runs (1-1000000)")
	webhookURL := flags.String("webhook", "", "HTTPS webhook URL (or literal loopback HTTP for labs)")
	secretFile := flags.String("webhook-secret-file", "", "file containing raw webhook HMAC secret")
	webhookCAFile := flags.String("webhook-ca-file", "", "additional PEM CA bundle for the HTTPS webhook")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if flags.NArg() != 0 {
		return exitError, fmt.Errorf("monitor: unexpected arguments %q", flags.Args())
	}
	if *profilePath == "" || *databasePath == "" {
		return exitError, errors.New("monitor: -profiles and -db are required")
	}
	if *interval < time.Second || *interval > time.Hour {
		return exitError, errors.New("monitor: -interval must be from 1s to 1h")
	}
	if math.IsNaN(*jitter) || *jitter < 0 || *jitter > 0.5 {
		return exitError, errors.New("monitor: -jitter must be from 0 to 0.5")
	}
	if *concurrency < 1 || *concurrency > runner.MaxConcurrency {
		return exitError, fmt.Errorf("monitor: -concurrency must be from 1 to %d", runner.MaxConcurrency)
	}
	if *retainDays < 0 || *retainDays > 36500 || *maxRuns < 1 || *maxRuns > 1000000 {
		return exitError, errors.New("monitor: -retain-days must be 0 to 36500 and -max-runs 1 to 1000000")
	}
	if (*webhookURL == "") != (*secretFile == "") {
		return exitError, errors.New("monitor: -webhook and -webhook-secret-file must be supplied together")
	}
	if *webhookCAFile != "" && *webhookURL == "" {
		return exitError, errors.New("monitor: -webhook-ca-file requires -webhook and -webhook-secret-file")
	}
	profileKey, err := outputPathKey(*profilePath)
	if err != nil {
		return exitError, err
	}
	databaseKey, err := outputPathKey(*databasePath)
	if err != nil {
		return exitError, err
	}
	if profileKey == databaseKey {
		return exitError, errors.New("monitor: profile and database must be different files")
	}
	targets, err := load(*profilePath)
	if err != nil {
		return exitError, err
	}
	var sink *monitor.Webhook
	if *webhookURL != "" {
		sink, err = monitor.NewWebhook(*webhookURL, *secretFile, *webhookCAFile)
		if err != nil {
			return exitError, err
		}
		defer func() { sink.CloseIdleConnections() }()
	}
	store, err := history.Open(*databasePath)
	if err != nil {
		return exitError, err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
			code = exitError
		}
	}()
	normalizedProfile := filepath.ToSlash(filepath.Clean(*profilePath))
	pending, err := store.PendingMonitorEvent(normalizedProfile)
	if err != nil {
		return exitError, err
	}
	if pending != nil && sink == nil {
		return exitError, errors.New("monitor: pending webhook events require the original webhook configuration")
	}
	if pending != nil && pending.SinkID != sink.SinkID() {
		return exitError, errors.New("monitor: pending webhook events belong to a different destination")
	}
	webhookRetryDelay := time.Second
	nextWebhookAttempt := time.Time{}
	deliverPending := func() error {
		if sink == nil || time.Now().Before(nextWebhookAttempt) {
			return nil
		}
		if err := sink.DeliverPending(ctx, store, normalizedProfile); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if _, writeErr := fmt.Fprintf(stderr, "monitor: webhook delivery failed; retrying in %s: %v\n", webhookRetryDelay, err); writeErr != nil {
				return fmt.Errorf("write webhook delivery error: %w", writeErr)
			}
			nextWebhookAttempt = time.Now().Add(webhookRetryDelay)
			webhookRetryDelay *= 2
			if webhookRetryDelay > time.Minute {
				webhookRetryDelay = time.Minute
			}
			return nil
		}
		webhookRetryDelay = time.Second
		nextWebhookAttempt = time.Time{}
		return nil
	}
	if err := deliverPending(); err != nil {
		return exitError, err
	}

	reloadTargets := func() error {
		newTargets, err := load(*profilePath)
		if err != nil {
			return err
		}
		newSink := sink
		if sink != nil {
			newSink, err = monitor.NewWebhook(*webhookURL, *secretFile, *webhookCAFile)
			if err != nil {
				return err
			}
		}
		if sink != nil {
			sink.CloseIdleConnections()
		}
		targets, sink = newTargets, newSink
		return nil
	}
	doReload := func() error {
		if err := reloadTargets(); err != nil {
			_, writeErr := fmt.Fprintf(stderr, "monitor: reload failed; keeping previous configuration: %v\n", err)
			return writeErr
		}
		_, err := fmt.Fprintln(stdout, "monitor: configuration reloaded")
		return err
	}
	for {
		if ctx.Err() != nil {
			return exitPass, nil
		}
		rep, err := collectCheck(ctx, *profilePath, targets, *concurrency)
		if err != nil {
			return exitError, err
		}
		if ctx.Err() != nil {
			return exitPass, nil
		}
		options := history.MonitorOptions{MaxRuns: *maxRuns, Notify: sink != nil}
		if *retainDays > 0 {
			options.RetainSince = rep.GeneratedAt.Add(-time.Duration(*retainDays) * 24 * time.Hour)
		}
		if sink != nil {
			options.SinkID = sink.SinkID()
		}
		if err := store.RecordMonitor(&rep, options); err != nil {
			return exitError, err
		}
		if _, err := fmt.Fprintf(stdout, "monitor: %d endpoint(s): %d passed, %d failed\n",
			rep.Summary.Endpoints, rep.Summary.Passed, rep.Summary.Failed); err != nil {
			return exitError, fmt.Errorf("write monitor summary: %w", err)
		}
		if err := deliverPending(); err != nil {
			return exitError, err
		}
		delay := time.Duration(float64(*interval) * (1 + (2*rand.Float64()-1)*(*jitter)))
		timer := time.NewTimer(delay)
	wait:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return exitPass, nil
			case _, ok := <-reload:
				if !ok {
					reload = nil
					continue
				}
				if err := doReload(); err != nil {
					timer.Stop()
					return exitError, fmt.Errorf("write reload status: %w", err)
				}
			case <-timer.C:
				break wait
			}
		}
		// Re-read files between cycles on all platforms, including Windows.
		if err := doReload(); err != nil {
			return exitError, fmt.Errorf("write reload status: %w", err)
		}
	}
}
