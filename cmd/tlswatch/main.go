// Command tlswatch validates profiles, checks endpoints, and audits local TLS
// lab services against them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/audit"
	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/historyapi"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/report"
)

// Exit codes. A failing endpoint is a policy result, distinct from being
// unable to run the check at all.
const (
	exitPass   = 0
	exitPolicy = 1
	exitError  = 2
)

const (
	defaultWatchInterval = time.Minute
	minWatchInterval     = time.Second
	maxWatchInterval     = time.Hour
	maxWatchRuns         = 1000
	defaultHistoryListen = "127.0.0.1:8080"
)

const usage = `Usage:
  tlswatch validate -profiles FILE
  tlswatch check    -profiles FILE [-report FILE|-] [-db FILE]
  tlswatch audit    -profiles FILE [-report FILE|-]
  tlswatch watch    -profiles FILE -runs N [-interval D] [-db FILE]
  tlswatch history  -db FILE [-endpoint NAME] [-limit N]
  tlswatch serve-history -db FILE [-listen LOOPBACK-IP:PORT]

validate  strictly parse a profile and load its trust material; no network use
check     observe each endpoint, apply its policy, and optionally write JSON/history
audit     run bounded TLS posture probes against one literal loopback target only
watch     repeat checks a bounded number of times, waiting between completed runs
history   display recent stored checks and certificate/TLS drift
serve-history serve read-only history over loopback HTTP

Exit codes: 0 all endpoints passed, 1 an endpoint failed policy,
2 usage, profile, material, database, or report-writing error.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	var err error
	code := exitPass
	switch args[0] {
	case "validate":
		err = validate(args[1:], stdout, stderr)
	case "check":
		code, err = check(ctx, args[1:], stdout, stderr)
	case "audit":
		code, err = auditCommand(ctx, args[1:], stdout, stderr)
	case "watch":
		code, err = watch(ctx, args[1:], stdout, stderr)
	case "history":
		err = showHistory(args[1:], stdout, stderr)
	case "serve-history":
		err = serveHistory(ctx, args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitPass
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
	if errors.Is(err, flag.ErrHelp) {
		return exitPass
	}
	if err != nil {
		fmt.Fprintf(stderr, "tlswatch: %v\n", err)
		return exitError
	}
	return code
}

func parseFlags(name string, args []string, stderr io.Writer, reportPath, databasePath *string) (string, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("profiles", "", "endpoint profile YAML file (required)")
	if reportPath != nil {
		flags.StringVar(reportPath, "report", "", `write a JSON report to this file, or "-" for stdout`)
	}
	if databasePath != nil {
		flags.StringVar(databasePath, "db", "", "record check history in this SQLite database")
	}
	if err := flags.Parse(args); err != nil {
		return "", err
	}
	if flags.NArg() != 0 {
		return "", fmt.Errorf("%s: unexpected arguments %q", name, flags.Args())
	}
	if *path == "" {
		return "", fmt.Errorf("%s: -profiles is required", name)
	}
	return *path, nil
}

// load parses the profile and prepares every target before any connection, so
// a bad file reference cannot leave a check half-run.
func load(path string) ([]*probe.Target, error) {
	file, err := profile.Load(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var errs []error
	targets := make([]*probe.Target, 0, len(file.Endpoints))
	for _, e := range file.Endpoints {
		t, err := probe.Prepare(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("endpoint %s: %w", e.Name, err))
			continue
		}
		targets = append(targets, t)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return targets, nil
}

func validate(args []string, stdout, stderr io.Writer) error {
	path, err := parseFlags("validate", args, stderr, nil, nil)
	if err != nil {
		return err
	}
	targets, err := load(path)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s: valid, %d endpoint(s); no connections were made\n", path, len(targets))
	return err
}

func check(ctx context.Context, args []string, stdout, stderr io.Writer) (code int, err error) {
	var reportPath string
	var databasePath string
	path, err := parseFlags("check", args, stderr, &reportPath, &databasePath)
	if err != nil {
		return exitError, err
	}
	targets, err := load(path)
	if err != nil {
		return exitError, err
	}
	var store *history.Store
	if databasePath != "" {
		store, err = history.Open(databasePath)
		if err != nil {
			return exitError, err
		}
		defer func() {
			if closeErr := store.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
				code = exitError
			}
		}()
	}
	return executeCheck(ctx, path, reportPath, targets, store, stdout, stderr)
}

func executeCheck(ctx context.Context, profilePath, reportPath string, targets []*probe.Target, store *history.Store, stdout, stderr io.Writer) (int, error) {
	// Keep stdout machine-readable when the JSON report goes there.
	summary := stdout
	if reportPath == "-" {
		summary = stderr
	}
	results := make([]report.Result, 0, len(targets))
	for _, t := range targets {
		obs := probe.Run(ctx, t, nil)
		res := policy.Evaluate(t.Endpoint, obs, time.Now())
		results = append(results, report.Result{
			Endpoint: t.Endpoint.Name, Decision: res.Decision, Findings: res.Findings, Observation: obs,
		})
		if _, err := fmt.Fprintf(summary, "%s %s\n", label(res.Decision), t.Endpoint.Name); err != nil {
			return exitError, fmt.Errorf("write check summary: %w", err)
		}
		for _, f := range res.Findings {
			if f.Status != policy.Pass {
				if _, err := fmt.Fprintf(summary, "  %s %s: %s\n", f.Status, f.Rule, f.Message); err != nil {
					return exitError, fmt.Errorf("write check finding: %w", err)
				}
			}
		}
	}
	rep := report.New(profilePath, time.Now(), results)
	if store != nil {
		if err := store.Record(&rep); err != nil {
			return exitError, err
		}
	}
	if _, err := fmt.Fprintf(summary, "%d endpoint(s): %d passed, %d failed\n",
		rep.Summary.Endpoints, rep.Summary.Passed, rep.Summary.Failed); err != nil {
		return exitError, fmt.Errorf("write check summary: %w", err)
	}

	switch reportPath {
	case "":
	case "-":
		if err := rep.Encode(stdout); err != nil {
			return exitError, err
		}
	default:
		if err := rep.WriteFile(reportPath); err != nil {
			return exitError, err
		}
	}
	if !rep.Passed() {
		return exitPolicy, nil
	}
	return exitPass, nil
}

func auditCommand(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profiles", "", "endpoint profile YAML file with one loopback endpoint (required)")
	reportPath := flags.String("report", "", `write a JSON audit report to this file, or "-" for stdout`)
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if flags.NArg() != 0 {
		return exitError, fmt.Errorf("audit: unexpected arguments %q", flags.Args())
	}
	if *profilePath == "" {
		return exitError, errors.New("audit: -profiles is required")
	}
	file, err := profile.Load(*profilePath)
	if err != nil {
		return exitError, fmt.Errorf("%s: %w", *profilePath, err)
	}
	if len(file.Endpoints) != 1 {
		return exitError, errors.New("audit: exactly one endpoint is required")
	}
	endpoint := file.Endpoints[0]
	if err := audit.ValidateTarget(endpoint); err != nil {
		return exitError, err
	}
	result, err := audit.Run(ctx, endpoint)
	if err != nil {
		return exitError, err
	}

	summary := stdout
	if *reportPath == "-" {
		summary = stderr
	}
	if _, err := fmt.Fprintf(summary, "AUDIT %s %s\n", strings.ToUpper(result.Decision), result.Endpoint); err != nil {
		return exitError, fmt.Errorf("write audit summary: %w", err)
	}
	for _, finding := range result.Findings {
		if finding.Status == audit.StatusPass {
			continue
		}
		if _, err := fmt.Fprintf(summary, "  %s %s: %s\n", finding.Status, finding.Rule, finding.Message); err != nil {
			return exitError, fmt.Errorf("write audit finding: %w", err)
		}
	}
	if result.Resumption != nil {
		if _, err := fmt.Fprintf(summary, "  session_resumption %s: %s\n", result.Resumption.Status, result.Resumption.Description); err != nil {
			return exitError, fmt.Errorf("write resumption summary: %w", err)
		}
	}
	switch *reportPath {
	case "":
	case "-":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return exitError, fmt.Errorf("write audit report: %w", err)
		}
	default:
		if err := result.WriteFile(*reportPath); err != nil {
			return exitError, err
		}
	}
	switch result.Decision {
	case audit.DecisionPass:
		return exitPass, nil
	case audit.DecisionFail:
		return exitPolicy, nil
	default:
		return exitError, nil
	}
}

func watch(ctx context.Context, args []string, stdout, stderr io.Writer) (code int, err error) {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profiles", "", "endpoint profile YAML file (required)")
	runs := flags.Int("runs", 0, "required number of check runs (1-1000)")
	interval := flags.Duration("interval", defaultWatchInterval, "delay after each run (1s-1h)")
	databasePath := flags.String("db", "", "record check history in this SQLite database")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if flags.NArg() != 0 {
		return exitError, fmt.Errorf("watch: unexpected arguments %q", flags.Args())
	}
	if *profilePath == "" {
		return exitError, errors.New("watch: -profiles is required")
	}
	if *runs < 1 || *runs > maxWatchRuns {
		return exitError, fmt.Errorf("watch: -runs must be from 1 to %d", maxWatchRuns)
	}
	if *interval < minWatchInterval || *interval > maxWatchInterval {
		return exitError, fmt.Errorf("watch: -interval must be from %s to %s", minWatchInterval, maxWatchInterval)
	}
	targets, err := load(*profilePath)
	if err != nil {
		return exitError, err
	}
	var store *history.Store
	if *databasePath != "" {
		store, err = history.Open(*databasePath)
		if err != nil {
			return exitError, err
		}
		defer func() {
			if closeErr := store.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
				code = exitError
			}
		}()
	}

	failed := false
	for run := 1; run <= *runs; run++ {
		if ctx.Err() != nil {
			_, err := fmt.Fprintln(stdout, "watch stopped: canceled")
			if err != nil {
				return exitError, err
			}
			break
		}
		if _, err := fmt.Fprintf(stdout, "Run %d/%d\n", run, *runs); err != nil {
			return exitError, fmt.Errorf("write watch progress: %w", err)
		}
		runCode, err := executeCheck(ctx, *profilePath, "", targets, store, stdout, stderr)
		if err != nil {
			return exitError, err
		}
		if runCode == exitPolicy {
			failed = true
		}
		if ctx.Err() != nil {
			if _, err := fmt.Fprintln(stdout, "watch stopped: canceled"); err != nil {
				return exitError, fmt.Errorf("write watch progress: %w", err)
			}
			break
		}
		if run == *runs {
			break
		}
		timer := time.NewTimer(*interval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	if failed {
		return exitPolicy, nil
	}
	return exitPass, nil
}

func showHistory(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("history", flag.ContinueOnError)
	flags.SetOutput(stderr)
	databasePath := flags.String("db", "", "SQLite history database (required)")
	endpoint := flags.String("endpoint", "", "show only this endpoint")
	limit := flags.Int("limit", 20, "maximum number of results (1-1000)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("history: unexpected arguments %q", flags.Args())
	}
	if *databasePath == "" {
		return errors.New("history: -db is required")
	}
	if _, err := os.Stat(*databasePath); err != nil {
		return fmt.Errorf("history database: %w", err)
	}
	store, err := history.Open(*databasePath)
	if err != nil {
		return err
	}
	entries, queryErr := store.History(*endpoint, *limit)
	closeErr := store.Close()
	if err := errors.Join(queryErr, closeErr); err != nil {
		return err
	}
	if len(entries) == 0 {
		_, err := fmt.Fprintln(stdout, "no history")
		return err
	}
	if _, err := fmt.Fprintln(stdout, "RUN\tCHECKED AT\tENDPOINT\tDECISION\tTLS\tLEAF SHA-256\tDRIFT"); err != nil {
		return err
	}
	for _, entry := range entries {
		version, fingerprint := "", ""
		if entry.Result.Observation.TLS != nil {
			version = entry.Result.Observation.TLS.Version
			chain := entry.Result.Observation.TLS.VerifiedChain
			if len(chain) > 0 {
				fingerprint = chain[0].SHA256
			}
		}
		if _, err := fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			entry.RunID, entry.CheckedAt.Format(time.RFC3339), entry.Result.Endpoint,
			entry.Result.Decision, version, fingerprint, historyDrift(entry.Result.Drift)); err != nil {
			return err
		}
	}
	return nil
}

func serveHistory(ctx context.Context, args []string, stdout, stderr io.Writer) (err error) {
	flags := flag.NewFlagSet("serve-history", flag.ContinueOnError)
	flags.SetOutput(stderr)
	databasePath := flags.String("db", "", "existing SQLite history database (required)")
	listenAddress := flags.String("listen", defaultHistoryListen, "literal loopback IP and port")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("serve-history: unexpected arguments %q", flags.Args())
	}
	if *databasePath == "" {
		return errors.New("serve-history: -db is required")
	}
	store, err := history.OpenReadOnly(*databasePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	listener, err := historyapi.Listen(*listenAddress)
	if err != nil {
		return err
	}
	handler, err := historyapi.NewHandler(store, listener.Addr())
	if err != nil {
		return errors.Join(err, listener.Close())
	}
	if _, err := fmt.Fprintf(stdout, "History API listening at http://%s\n", listener.Addr()); err != nil {
		return errors.Join(fmt.Errorf("write server address: %w", err), listener.Close())
	}
	return historyapi.Serve(ctx, listener, handler)
}

func historyDrift(drift *report.Drift) string {
	if drift == nil {
		return "not compared"
	}
	if len(drift.Changes) == 0 {
		return "none"
	}
	var changes []string
	for _, change := range drift.Changes {
		changes = append(changes, fmt.Sprintf("%s: %s -> %s", change.Field, change.Previous, change.Current))
	}
	return strings.Join(changes, ", ")
}

func label(s policy.Status) string {
	if s == policy.Pass {
		return "PASS"
	}
	return "FAIL"
}
