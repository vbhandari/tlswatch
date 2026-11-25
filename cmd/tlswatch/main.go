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
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/artifact"
	"github.com/vbhandari/tlswatch/internal/audit"
	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/historyapi"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/report"
	"github.com/vbhandari/tlswatch/internal/reportdiff"
	"github.com/vbhandari/tlswatch/internal/runner"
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
	defaultConcurrency   = 1
	defaultHistoryListen = "127.0.0.1:8080"
)

const usage = `Usage:
  tlswatch validate -profiles FILE
  tlswatch check    -profiles FILE [-report FILE|-] [-junit FILE|-] [-sarif FILE|-] [-metrics FILE|-] [-concurrency N] [-db FILE]
  tlswatch audit    -profiles FILE [-report FILE|-]
  tlswatch watch    -profiles FILE -runs N [-interval D] [-concurrency N] [-db FILE]
  tlswatch monitor  -profiles FILE -db FILE [-interval D] [-jitter F] [-concurrency N] [-max-runs N] [-retain-days N] [-webhook URL -webhook-secret-file FILE [-webhook-ca-file FILE]]
  tlswatch history  -db FILE [-endpoint NAME] [-limit N]
  tlswatch inspect  [-format human|json] [-key PRIVATE_KEY_FILE] FILE
  tlswatch diff     [-format human|json] BEFORE.json AFTER.json
  tlswatch diff     [-format human|json] -db FILE -from RUN_ID -to RUN_ID
  tlswatch serve-history -db FILE [-listen LOOPBACK-IP:PORT]
  tlswatch serve-remote -db FILE -host HOST -server-cert FILE -server-key FILE -client-ca FILE [-listen IP:PORT]

validate  strictly parse a profile and load its trust material; no network use
check     observe endpoints with bounded concurrency, apply policy, and write reports/history
audit     run bounded TLS posture probes against one literal loopback target only
watch     repeat checks a bounded number of times, waiting between completed runs
monitor   continuously check, retain history, and optionally send signed transitions
history   display recent stored checks and certificate/TLS drift
inspect   inspect a certificate bundle, private key, or PKCS#10 request offline
diff      compare check reports or two SQLite history runs
serve-history serve read-only history over loopback HTTP
serve-remote  serve read-only history over mutually authenticated TLS

Exit codes: 0 success/no regressions, 1 policy failure or regression,
2 usage, input, material, database, or report-writing error.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), terminationSignals()...)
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
	case "monitor":
		reload, stopReload := reloadSignals()
		code, err = monitorCommand(ctx, args[1:], stdout, stderr, reload)
		stopReload()
	case "history":
		err = showHistory(args[1:], stdout, stderr)
	case "inspect":
		code, err = inspectCommand(args[1:], stdout, stderr)
	case "diff":
		code, err = diffCommand(args[1:], stdout, stderr)
	case "serve-history":
		err = serveHistory(ctx, args[1:], stdout, stderr)
	case "serve-remote":
		err = serveRemote(ctx, args[1:], stdout, stderr)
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

func parseFlags(name string, args []string, stderr io.Writer) (string, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("profiles", "", "endpoint profile YAML file (required)")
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
	path, err := parseFlags("validate", args, stderr)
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
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	profilePath := flags.String("profiles", "", "endpoint profile YAML file (required)")
	reportPath := flags.String("report", "", "write a JSON report to this file, or '-' for stdout")
	junitPath := flags.String("junit", "", "write a JUnit XML report to this file, or '-' for stdout")
	sarifPath := flags.String("sarif", "", "write a SARIF 2.1.0 report to this file, or '-' for stdout")
	metricsPath := flags.String("metrics", "", "write OpenMetrics text to this file, or '-' for stdout")
	databasePath := flags.String("db", "", "record check history in this SQLite database")
	concurrency := flags.Int("concurrency", defaultConcurrency, "maximum simultaneous endpoint checks (1-32)")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if flags.NArg() != 0 {
		return exitError, fmt.Errorf("check: unexpected arguments %q", flags.Args())
	}
	if *profilePath == "" {
		return exitError, errors.New("check: -profiles is required")
	}
	if *concurrency < 1 || *concurrency > runner.MaxConcurrency {
		return exitError, fmt.Errorf("check: -concurrency must be from 1 to %d", runner.MaxConcurrency)
	}
	if err := validateCheckOutputPaths(*profilePath, *databasePath, *reportPath, *junitPath, *sarifPath, *metricsPath); err != nil {
		return exitError, err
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
	return executeCheck(ctx, *profilePath, targets, store, checkOptions{
		ReportPath: *reportPath, JUnitPath: *junitPath, SARIFPath: *sarifPath,
		MetricsPath: *metricsPath, Concurrency: *concurrency,
	}, stdout, stderr)
}

type checkOptions struct {
	ReportPath  string
	JUnitPath   string
	SARIFPath   string
	MetricsPath string
	Concurrency int
}

func (o checkOptions) writesStdout() bool {
	return o.ReportPath == "-" || o.JUnitPath == "-" || o.SARIFPath == "-" || o.MetricsPath == "-"
}

func validateCheckOutputPaths(profilePath, databasePath string, paths ...string) error {
	seen := make(map[string]string)
	stdoutCount := 0
	names := []string{"-report", "-junit", "-sarif", "-metrics"}
	reserved := make(map[string]string, 2)
	for _, input := range []struct{ name, path string }{
		{name: "-profiles", path: profilePath},
		{name: "-db", path: databasePath},
	} {
		if input.path == "" {
			continue
		}
		key, err := outputPathKey(input.path)
		if err != nil {
			return fmt.Errorf("check: resolve %s path: %w", input.name, err)
		}
		if _, exists := reserved[key]; !exists {
			reserved[key] = input.name
		}
	}
	for index, path := range paths {
		if path == "" {
			continue
		}
		if path == "-" {
			stdoutCount++
			continue
		}
		key, err := outputPathKey(path)
		if err != nil {
			return fmt.Errorf("check: resolve %s output path: %w", names[index], err)
		}
		if input, exists := reserved[key]; exists {
			return fmt.Errorf("check: %s output must not overwrite %s", names[index], input)
		}
		if previous, exists := seen[key]; exists {
			return fmt.Errorf("check: %s and %s outputs must use different files", previous, names[index])
		}
		seen[key] = names[index]
	}
	if stdoutCount > 1 {
		return errors.New("check: at most one report format may write to stdout")
	}
	return nil
}

func outputPathKey(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	key := filepath.Clean(absolute)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key, nil
}

func executeCheck(ctx context.Context, profilePath string, targets []*probe.Target, store *history.Store, options checkOptions, stdout, stderr io.Writer) (int, error) {
	// Keep stdout machine-readable when any report format goes there.
	summary := stdout
	if options.writesStdout() {
		summary = stderr
	}
	rep, err := collectCheck(ctx, profilePath, targets, options.Concurrency)
	if err != nil {
		return exitError, err
	}
	if store != nil {
		if err := store.Record(&rep); err != nil {
			return exitError, err
		}
	}
	for _, result := range rep.Results {
		if _, err := fmt.Fprintf(summary, "%s %s\n", label(result.Decision), result.Endpoint); err != nil {
			return exitError, fmt.Errorf("write check summary: %w", err)
		}
		for _, finding := range result.Findings {
			if finding.Status != policy.Pass {
				if _, err := fmt.Fprintf(summary, "  %s %s: %s\n", finding.Status, finding.Rule, finding.Message); err != nil {
					return exitError, fmt.Errorf("write check finding: %w", err)
				}
			}
		}
	}
	if _, err := fmt.Fprintf(summary, "%d endpoint(s): %d passed, %d failed\n",
		rep.Summary.Endpoints, rep.Summary.Passed, rep.Summary.Failed); err != nil {
		return exitError, fmt.Errorf("write check summary: %w", err)
	}

	switch options.ReportPath {
	case "":
	case "-":
		if err := rep.Encode(stdout); err != nil {
			return exitError, err
		}
	default:
		if err := rep.WriteFile(options.ReportPath); err != nil {
			return exitError, err
		}
	}
	if options.JUnitPath != "" {
		if options.JUnitPath == "-" {
			if err := rep.EncodeJUnit(stdout); err != nil {
				return exitError, err
			}
		} else if err := rep.WriteJUnitFile(options.JUnitPath); err != nil {
			return exitError, err
		}
	}
	if options.SARIFPath != "" {
		if options.SARIFPath == "-" {
			if err := rep.EncodeSARIF(stdout); err != nil {
				return exitError, err
			}
		} else if err := rep.WriteSARIFFile(options.SARIFPath); err != nil {
			return exitError, err
		}
	}
	if options.MetricsPath != "" {
		if options.MetricsPath == "-" {
			if err := rep.EncodeOpenMetrics(stdout); err != nil {
				return exitError, err
			}
		} else if err := rep.WriteOpenMetricsFile(options.MetricsPath); err != nil {
			return exitError, err
		}
	}
	if !rep.Passed() {
		return exitPolicy, nil
	}
	return exitPass, nil
}

func collectCheck(ctx context.Context, profilePath string, targets []*probe.Target, concurrency int) (report.Report, error) {
	results, err := runner.Map(ctx, targets, concurrency, func(ctx context.Context, t *probe.Target) report.Result {
		obs := probe.Run(ctx, t, nil)
		res := policy.Evaluate(t.Endpoint, obs, time.Now())
		return report.Result{
			Endpoint: t.Endpoint.Name, Decision: res.Decision, Findings: res.Findings, Observation: obs,
		}
	})
	if err != nil {
		return report.Report{}, fmt.Errorf("run checks: %w", err)
	}
	return report.New(profilePath, time.Now(), results), nil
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
	if err := validateCheckOutputPaths(*profilePath, "", *reportPath); err != nil {
		return exitError, fmt.Errorf("audit: %w", err)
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
	concurrency := flags.Int("concurrency", defaultConcurrency, "maximum simultaneous endpoint checks (1-32)")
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
	if *concurrency < 1 || *concurrency > runner.MaxConcurrency {
		return exitError, fmt.Errorf("watch: -concurrency must be from 1 to %d", runner.MaxConcurrency)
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
		runCode, err := executeCheck(ctx, *profilePath, targets, store,
			checkOptions{Concurrency: *concurrency}, stdout, stderr)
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
		if tlsState := entry.Result.Observation.TLS; tlsState != nil {
			version = tlsState.Version
			if len(tlsState.VerifiedChain) > 0 {
				fingerprint = tlsState.VerifiedChain[0].SHA256
			}
		} else {
			var versions, fingerprints []string
			for _, replica := range entry.Result.Observation.Replicas {
				if replica.TLS != nil {
					if replica.TLS.Version != "" {
						versions = append(versions, replica.Address+"="+replica.TLS.Version)
					}
					if len(replica.TLS.VerifiedChain) > 0 && replica.TLS.VerifiedChain[0].SHA256 != "" {
						fingerprints = append(fingerprints, replica.Address+"="+replica.TLS.VerifiedChain[0].SHA256)
					}
				}
			}
			version, fingerprint = strings.Join(versions, ", "), strings.Join(fingerprints, ", ")
		}
		if _, err := fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			entry.RunID, entry.CheckedAt.Format(time.RFC3339), entry.Result.Endpoint,
			entry.Result.Decision, version, fingerprint, historyDrift(entry.Result.Drift)); err != nil {
			return err
		}
	}
	return nil
}

func inspectCommand(args []string, stdout, stderr io.Writer) (int, error) {
	flags := flag.NewFlagSet("inspect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "human", "output format: human or json")
	keyPath := flags.String("key", "", "optional separate private key file to compare")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if flags.NArg() != 1 {
		return exitError, errors.New("inspect: exactly one artifact file is required")
	}
	if *format != "human" && *format != "json" {
		return exitError, errors.New("inspect: -format must be human or json")
	}
	path := flags.Arg(0)
	doc, err := artifact.InspectFile(path, *keyPath, time.Now())
	if err != nil {
		return exitError, err
	}
	if *format == "json" {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(doc); err != nil {
			return exitError, fmt.Errorf("write inspection JSON: %w", err)
		}
	} else if err := writeInspectionSummary(stdout, path, doc); err != nil {
		return exitError, err
	}
	if !doc.Valid {
		return exitPolicy, nil
	}
	return exitPass, nil
}

func writeInspectionSummary(w io.Writer, path string, doc artifact.Document) error {
	status := "PASS"
	if !doc.Valid {
		status = "FAIL"
	}
	if _, err := fmt.Fprintf(w, "INSPECT %s %s (%s)\n", status, path, doc.ArtifactType); err != nil {
		return fmt.Errorf("write inspection summary: %w", err)
	}
	if _, err := fmt.Fprintln(w, "  trust verification: not performed offline"); err != nil {
		return fmt.Errorf("write inspection summary: %w", err)
	}
	for i, cert := range doc.Certificates {
		key := fmt.Sprintf("%s %d bits", cert.PublicKeyAlgorithm, cert.PublicKeyBits)
		if cert.PublicKeyCurve != "" {
			key += " (" + cert.PublicKeyCurve + ")"
		}
		if _, err := fmt.Fprintf(w, "  certificate %d: %s\n    issuer: %s\n    key: %s\n    sha256: %s\n    spki_sha256: %s\n    validity: %s to %s (%d seconds remaining)\n    SANs: DNS=%s IP=%s email=%s URI=%s\n    EKU: %s\n",
			i, cert.Subject, cert.Issuer, key,
			cert.SHA256, cert.SPKISHA256,
			cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339),
			cert.RemainingValiditySeconds, strings.Join(cert.DNSNames, ","),
			strings.Join(cert.IPAddresses, ","), strings.Join(cert.EmailAddresses, ","), strings.Join(cert.URIs, ","),
			strings.Join(cert.ExtendedKeyUsage, ",")); err != nil {
			return fmt.Errorf("write certificate summary: %w", err)
		}
	}
	if doc.ChainOrdered != nil {
		if _, err := fmt.Fprintf(w, "  chain ordering: %t\n", *doc.ChainOrdered); err != nil {
			return fmt.Errorf("write chain summary: %w", err)
		}
	}
	if doc.CSR != nil {
		key := fmt.Sprintf("%s %d bits", doc.CSR.PublicKeyAlgorithm, doc.CSR.PublicKeyBits)
		if doc.CSR.PublicKeyCurve != "" {
			key += " (" + doc.CSR.PublicKeyCurve + ")"
		}
		if _, err := fmt.Fprintf(w, "  CSR subject: %s\n  CSR key: %s\n  CSR signature valid: %t\n  CSR SANs: DNS=%s IP=%s email=%s URI=%s\n",
			doc.CSR.Subject, key,
			doc.CSR.SignatureValid, strings.Join(doc.CSR.DNSNames, ","),
			strings.Join(doc.CSR.IPAddresses, ","), strings.Join(doc.CSR.EmailAddresses, ","), strings.Join(doc.CSR.URIs, ",")); err != nil {
			return fmt.Errorf("write CSR summary: %w", err)
		}
	}
	if doc.PrivateKey != nil {
		if _, err := fmt.Fprintf(w, "  private key public component: %s %d bits, SPKI SHA-256 %s\n",
			doc.PrivateKey.PublicKeyAlgorithm, doc.PrivateKey.PublicKeyBits, doc.PrivateKey.SPKISHA256); err != nil {
			return fmt.Errorf("write key summary: %w", err)
		}
		switch {
		case doc.KeyPairMatch == nil:
			if _, err := fmt.Fprintln(w, "  key pair match: not checked (no certificate or CSR supplied)"); err != nil {
				return fmt.Errorf("write key match summary: %w", err)
			}
		case *doc.KeyPairMatch:
			if _, err := fmt.Fprintln(w, "  key pair match: yes"); err != nil {
				return fmt.Errorf("write key match summary: %w", err)
			}
		default:
			if _, err := fmt.Fprintln(w, "  key pair match: no"); err != nil {
				return fmt.Errorf("write key match summary: %w", err)
			}
		}
	}
	for _, issue := range doc.Issues {
		if _, err := fmt.Fprintf(w, "  issue: %s\n", issue); err != nil {
			return fmt.Errorf("write inspection issue: %w", err)
		}
	}
	return nil
}

func diffCommand(args []string, stdout, stderr io.Writer) (int, error) {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "human", "output format: human or json")
	databasePath := flags.String("db", "", "existing SQLite history database")
	fromRun := flags.Int64("from", 0, "earlier history run ID")
	toRun := flags.Int64("to", 0, "later history run ID")
	if err := flags.Parse(args); err != nil {
		return exitError, err
	}
	if *format != "human" && *format != "json" {
		return exitError, errors.New("diff: -format must be human or json")
	}

	var beforeResults, afterResults []report.Result
	var beforeLabel, afterLabel string
	if *databasePath == "" {
		if *fromRun != 0 || *toRun != 0 || flags.NArg() != 2 {
			return exitError, errors.New("diff: provide BEFORE.json AFTER.json, or -db FILE -from RUN_ID -to RUN_ID")
		}
		beforeLabel, afterLabel = flags.Arg(0), flags.Arg(1)
		before, err := readReport(beforeLabel)
		if err != nil {
			return exitError, fmt.Errorf("before report: %w", err)
		}
		after, err := readReport(afterLabel)
		if err != nil {
			return exitError, fmt.Errorf("after report: %w", err)
		}
		beforeResults, afterResults = before.Results, after.Results
	} else {
		if flags.NArg() != 0 || *fromRun < 1 || *toRun < 1 {
			return exitError, errors.New("diff: -db requires positive -from and -to run IDs and no positional files")
		}
		store, err := history.OpenReadOnly(*databasePath)
		if err != nil {
			return exitError, err
		}
		beforeEntries, beforeErr := store.RunResults(*fromRun)
		afterEntries, afterErr := store.RunResults(*toRun)
		closeErr := store.Close()
		if err := errors.Join(beforeErr, afterErr, closeErr); err != nil {
			return exitError, err
		}
		for _, entry := range beforeEntries {
			beforeResults = append(beforeResults, entry.Result)
		}
		for _, entry := range afterEntries {
			afterResults = append(afterResults, entry.Result)
		}
		beforeLabel, afterLabel = fmt.Sprintf("run %d", *fromRun), fmt.Sprintf("run %d", *toRun)
	}
	result, err := reportdiff.Compare(beforeResults, afterResults)
	if err != nil {
		return exitError, err
	}
	result.Before, result.After = beforeLabel, afterLabel
	if *format == "json" {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			return exitError, fmt.Errorf("write diff JSON: %w", err)
		}
	} else if err := writeDiffSummary(stdout, result); err != nil {
		return exitError, err
	}
	if result.Regressions != 0 {
		return exitPolicy, nil
	}
	return exitPass, nil
}

const maxReportFileSize = 64 << 20

func readReport(path string) (report.Report, error) {
	file, err := os.Open(path)
	if err != nil {
		return report.Report{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxReportFileSize+1))
	if err != nil {
		return report.Report{}, err
	}
	if len(data) > maxReportFileSize {
		return report.Report{}, fmt.Errorf("report exceeds %d-byte limit", maxReportFileSize)
	}
	var decoded report.Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		return report.Report{}, fmt.Errorf("decode JSON: %w", err)
	}
	if decoded.SchemaVersion < 1 || decoded.SchemaVersion > report.SchemaVersion {
		return report.Report{}, fmt.Errorf("unsupported report schema version %d", decoded.SchemaVersion)
	}
	if decoded.Tool != "tlswatch" {
		return report.Report{}, fmt.Errorf("expected a tlswatch check report, got tool %q", decoded.Tool)
	}
	return decoded, nil
}

func writeDiffSummary(w io.Writer, result reportdiff.Document) error {
	if _, err := fmt.Fprintf(w, "DIFF %s -> %s: %d regression(s), %d recovery(ies), %d change(s)\n",
		result.Before, result.After, result.Regressions, result.Recoveries, len(result.Changes)); err != nil {
		return fmt.Errorf("write diff summary: %w", err)
	}
	if len(result.Changes) == 0 {
		_, err := fmt.Fprintln(w, "  no changes detected")
		return err
	}
	for _, change := range result.Changes {
		target := change.Endpoint
		if change.Address != "" {
			target += " [" + change.Address + "]"
		}
		var line string
		switch change.Kind {
		case reportdiff.Regression:
			line = fmt.Sprintf("REGRESSION %s: %s -> %s", target, change.Before, change.After)
		case reportdiff.Recovery:
			line = fmt.Sprintf("RECOVERY %s: %s -> %s", target, change.Before, change.After)
		case reportdiff.CertificateRotation:
			line = fmt.Sprintf("CERTIFICATE ROTATION %s: %s -> %s", target, change.Before, change.After)
		case reportdiff.TLSParameterShift:
			line = fmt.Sprintf("TLS SHIFT %s %s: %s -> %s", target, change.Field, change.Before, change.After)
		case reportdiff.EndpointAdded:
			line = fmt.Sprintf("ENDPOINT ADDED %s: %s", target, change.After)
		case reportdiff.EndpointRemoved:
			line = fmt.Sprintf("ENDPOINT REMOVED %s: %s", target, change.Before)
		case reportdiff.ReplicaAdded:
			line = fmt.Sprintf("REPLICA ADDED %s", target)
		case reportdiff.ReplicaRemoved:
			line = fmt.Sprintf("REPLICA REMOVED %s", target)
		}
		if _, err := fmt.Fprintf(w, "  %s\n", line); err != nil {
			return fmt.Errorf("write diff change: %w", err)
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
	var changes []string
	for _, change := range drift.Changes {
		changes = append(changes, fmt.Sprintf("%s: %s -> %s", change.Field, change.Previous, change.Current))
	}
	for _, replica := range drift.Replicas {
		for _, change := range replica.Changes {
			changes = append(changes, fmt.Sprintf("%s %s: %s -> %s", replica.Address,
				change.Field, change.Previous, change.Current))
		}
	}
	if len(changes) == 0 {
		return "none"
	}
	return strings.Join(changes, ", ")
}

func label(s policy.Status) string {
	if s == policy.Pass {
		return "PASS"
	}
	return "FAIL"
}
