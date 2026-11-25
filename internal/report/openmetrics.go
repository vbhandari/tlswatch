package report

import (
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
)

// EncodeOpenMetrics writes endpoint decisions, earliest verified-chain
// expiration, and measured TLS handshake durations in OpenMetrics text format.
func (r Report) EncodeOpenMetrics(w io.Writer) error {
	var out strings.Builder
	out.WriteString("# HELP tlswatch_endpoint_pass Whether the endpoint policy passed (1) or failed (0).\n")
	out.WriteString("# TYPE tlswatch_endpoint_pass gauge\n")
	for _, result := range r.Results {
		value := 0
		if result.Decision == policy.Pass {
			value = 1
		}
		fmt.Fprintf(&out, "tlswatch_endpoint_pass{endpoint=\"%s\"} %d\n", metricEscape(result.Endpoint), value)
	}

	out.WriteString("# HELP tlswatch_cert_earliest_expiry_seconds Seconds until the earliest verified-chain certificate expiry.\n")
	out.WriteString("# TYPE tlswatch_cert_earliest_expiry_seconds gauge\n")
	r.walkTLSMetrics(func(endpoint, address string, tlsState *probe.TLSState, _ *probe.Timings, startedAt time.Time) {
		if tlsState == nil {
			return
		}
		var earliest time.Time
		for _, certificate := range tlsState.VerifiedChain {
			if certificate.NotAfter.IsZero() {
				continue
			}
			if earliest.IsZero() || certificate.NotAfter.Before(earliest) {
				earliest = certificate.NotAfter
			}
		}
		if earliest.IsZero() {
			return
		}
		labels := metricLabels(endpoint, address)
		seconds := float64(earliest.Sub(startedAt)) / float64(time.Second)
		fmt.Fprintf(&out, "tlswatch_cert_earliest_expiry_seconds{%s} %s\n",
			labels, strconv.FormatFloat(seconds, 'g', -1, 64))
	})
	out.WriteString("# HELP tlswatch_handshake_duration_ms TLS handshake duration in milliseconds.\n")
	out.WriteString("# TYPE tlswatch_handshake_duration_ms gauge\n")
	r.walkTLSMetrics(func(endpoint, address string, _ *probe.TLSState, timings *probe.Timings, _ time.Time) {
		if timings == nil || timings.HandshakeMS == nil ||
			math.IsNaN(*timings.HandshakeMS) || math.IsInf(*timings.HandshakeMS, 0) {
			return
		}
		fmt.Fprintf(&out, "tlswatch_handshake_duration_ms{%s} %s\n",
			metricLabels(endpoint, address), strconv.FormatFloat(*timings.HandshakeMS, 'g', -1, 64))
	})
	out.WriteString("# EOF\n")
	if _, err := io.WriteString(w, out.String()); err != nil {
		return fmt.Errorf("write OpenMetrics: %w", err)
	}
	return nil
}

func (r Report) walkTLSMetrics(fn func(string, string, *probe.TLSState, *probe.Timings, time.Time)) {
	for _, result := range r.Results {
		obs := result.Observation
		startedAt := obs.StartedAt
		if startedAt.IsZero() {
			startedAt = r.GeneratedAt
		}
		if len(obs.Replicas) == 0 {
			fn(result.Endpoint, obs.Address, obs.TLS, obs.Timings, startedAt)
			continue
		}
		for _, replica := range obs.Replicas {
			fn(result.Endpoint, replica.Address, replica.TLS, replica.Timings, startedAt)
		}
	}
}

func metricLabels(endpoint, address string) string {
	return fmt.Sprintf("endpoint=\"%s\",address=\"%s\"", metricEscape(endpoint), metricEscape(address))
}

func metricEscape(value string) string {
	return strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"").Replace(value)
}

func (r Report) WriteOpenMetricsFile(path string) error {
	return writeAtomic(path, "metrics", r.EncodeOpenMetrics)
}
