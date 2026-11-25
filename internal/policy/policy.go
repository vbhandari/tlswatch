// Package policy decides whether a probe observation meets an endpoint's
// requirements. It reads evidence; it never connects to anything.
package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/spiffe"
)

// Status is the outcome of one rule or of an endpoint as a whole.
type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail"
	// Skip means a rule could not be evaluated because earlier evidence was
	// missing; it never counts as a pass on its own.
	Skip Status = "skip"
)

// Rule names, stable for report consumers.
const (
	RuleServerVerified        = "server_verified"
	RuleMinTLSVersion         = "min_tls_version"
	RuleMinRemainingValidity  = "min_remaining_validity"
	RuleHTTPStatus            = "http_status"
	RulePublicKeyAlgorithm    = "public_key_algorithm"
	RuleMinRSABits            = "min_rsa_bits"
	RuleSentIntermediates     = "sent_intermediates"
	RuleSPKIPin               = "spki_pin"
	RuleExpectedALPN          = "expected_alpn"
	RuleAllowedCipherSuite    = "allowed_cipher_suites"
	RuleForwardSecrecy        = "forward_secrecy"
	RuleMaxHandshakeDuration  = "max_handshake_duration"
	RuleSPIFFEIdentity        = "spiffe_identity"
	RuleOCSPStaple            = "ocsp_staple"
	RuleOCSPRemainingValidity = "min_ocsp_remaining_validity"
	RuleRevocationStatus      = "forbid_revoked_status"
	RuleActiveRevocation      = "active_revocation"
	RuleMinSCTCount           = "min_sct_count"
	RuleReplicaConsistency    = "replica_consistency"
	RulePQKeyExchange         = "require_pq_key_exchange"
	RuleMaxChainBytes         = "max_chain_bytes"
)

const skipped = "not evaluated: no verified TLS handshake"

// Finding is the result of evaluating one rule.
type Finding struct {
	Rule    string `json:"rule"`
	Status  Status `json:"status"`
	Message string `json:"message"`
}

// Result is the endpoint-level decision and the findings that produced it.
type Result struct {
	Decision Status    `json:"decision"`
	Findings []Finding `json:"findings"`
}

var tlsRank = map[string]int{profile.TLS12: 12, profile.TLS13: 13}

// Evaluate applies the endpoint's policy to an observation at time now.
func Evaluate(e profile.Endpoint, obs probe.Observation, now time.Time) Result {
	if len(obs.Replicas) > 0 {
		return evaluateReplicas(e, obs, now)
	}
	var findings []Finding
	add := func(rule string, s Status, format string, args ...any) {
		findings = append(findings, Finding{Rule: rule, Status: s, Message: fmt.Sprintf(format, args...)})
	}
	tlsState := obs.TLS

	if tlsState != nil {
		if e.SPIFFEID != "" || e.SPIFFETrustDomain != "" {
			add(RuleServerVerified, Pass, "server certificate chain verified against configured roots")
		} else {
			add(RuleServerVerified, Pass, "server certificate verified for %q", obs.ServerName)
		}
	} else if obs.Error != nil {
		add(RuleServerVerified, Fail, "%s failed (%s): %s", obs.Error.Stage, obs.Error.Kind, obs.Error.Message)
	} else {
		add(RuleServerVerified, Fail, "no TLS evidence was recorded")
	}

	evaluateSPIFFEIdentity(e, tlsState, add)

	want := e.Policy.MinTLSVersion
	switch {
	case tlsState == nil:
		add(RuleMinTLSVersion, Skip, skipped)
	case tlsRank[tlsState.Version] >= tlsRank[want]:
		add(RuleMinTLSVersion, Pass, "negotiated TLS %s, minimum %s", tlsState.Version, want)
	default:
		add(RuleMinTLSVersion, Fail, "negotiated TLS %s, minimum %s", tlsState.Version, want)
	}

	if expected := e.Policy.ExpectedALPN; expected != "" {
		switch {
		case tlsState == nil:
			add(RuleExpectedALPN, Skip, skipped)
		case tlsState.ALPN == expected:
			add(RuleExpectedALPN, Pass, "negotiated ALPN %q", expected)
		default:
			add(RuleExpectedALPN, Fail, "negotiated ALPN %q, expected %q", tlsState.ALPN, expected)
		}
	}

	if allowed := e.Policy.AllowedCipherSuites; len(allowed) > 0 {
		switch {
		case tlsState == nil:
			add(RuleAllowedCipherSuite, Skip, skipped)
		case slices.Contains(allowed, tlsState.CipherSuite):
			add(RuleAllowedCipherSuite, Pass, "negotiated cipher suite %s is allowed", tlsState.CipherSuite)
		default:
			add(RuleAllowedCipherSuite, Fail, "negotiated cipher suite %s is not in the allowed list", tlsState.CipherSuite)
		}
	}

	if e.Policy.RequireForwardSecrecy {
		switch {
		case tlsState == nil:
			add(RuleForwardSecrecy, Skip, skipped)
		case hasForwardSecrecy(tlsState.Version, tlsState.CipherSuite, tlsState.KeyExchangeGroup):
			add(RuleForwardSecrecy, Pass, "negotiated %s with forward secrecy", tlsState.CipherSuite)
		default:
			add(RuleForwardSecrecy, Fail, "negotiated %s does not provide forward secrecy", tlsState.CipherSuite)
		}
	}
	if e.Policy.RequirePQKeyExchange {
		switch {
		case tlsState == nil:
			add(RulePQKeyExchange, Skip, skipped)
		case tlsState.KeyExchangeClass == "":
			add(RulePQKeyExchange, Fail, "negotiated key exchange group is unavailable or unrecognized")
		case tlsState.KeyExchangeClass == "post_quantum_hybrid":
			add(RulePQKeyExchange, Pass, "negotiated hybrid post-quantum group %s", tlsState.KeyExchangeGroup)
		default:
			add(RulePQKeyExchange, Fail, "negotiated non-hybrid group %s", tlsState.KeyExchangeGroup)
		}
	}
	if max := e.Policy.MaxChainBytes; max != nil {
		switch {
		case tlsState == nil:
			add(RuleMaxChainBytes, Skip, skipped)
		case tlsState.VerifiedChainBytes == nil:
			add(RuleMaxChainBytes, Fail, "verified chain size is unavailable")
		case *tlsState.VerifiedChainBytes > *max:
			add(RuleMaxChainBytes, Fail, "verified chain is %d DER bytes, maximum %d", *tlsState.VerifiedChainBytes, *max)
		default:
			add(RuleMaxChainBytes, Pass, "verified chain is %d DER bytes, maximum %d", *tlsState.VerifiedChainBytes, *max)
		}
	}

	if max := e.Policy.MaxHandshakeDuration; max.IsSet() {
		switch {
		case obs.Timings == nil || obs.Timings.HandshakeMS == nil:
			add(RuleMaxHandshakeDuration, Skip, "not evaluated: no TLS handshake timing was recorded")
		case *obs.Timings.HandshakeMS > float64(max.Duration)/float64(time.Millisecond):
			add(RuleMaxHandshakeDuration, Fail, "TLS handshake took %gms, maximum %s", *obs.Timings.HandshakeMS, max.Duration)
		default:
			add(RuleMaxHandshakeDuration, Pass, "TLS handshake took %gms, maximum %s", *obs.Timings.HandshakeMS, max.Duration)
		}
	}

	if min := e.Policy.MinRemainingValidity; min.IsSet() {
		switch {
		case tlsState == nil || len(tlsState.VerifiedChain) == 0:
			add(RuleMinRemainingValidity, Skip, skipped)
		default:
			// Any certificate in the chain, not just the leaf, can expire first.
			soonest := tlsState.VerifiedChain[0]
			for _, c := range tlsState.VerifiedChain[1:] {
				if c.NotAfter.Before(soonest.NotAfter) {
					soonest = c
				}
			}
			remaining := soonest.NotAfter.Sub(now).Truncate(time.Second)
			status := Pass
			if remaining < min.Duration {
				status = Fail
			}
			add(RuleMinRemainingValidity, status, "%q expires in %s (at %s), minimum %s",
				soonest.Subject, remaining, soonest.NotAfter.Format(time.RFC3339), min.Duration)
		}
	}

	evaluateChain(e.Policy, tlsState, add)
	evaluateLifecycle(e, tlsState, now, add)

	if h := e.HTTP; h != nil {
		switch {
		case tlsState == nil:
			add(RuleHTTPStatus, Skip, skipped)
		case obs.HTTP == nil && obs.Error != nil && obs.Error.Stage != probe.StageHTTP:
			add(RuleHTTPStatus, Skip, "not evaluated: HTTP request did not run after %s failure", obs.Error.Stage)
		case obs.HTTP == nil && obs.Error != nil:
			add(RuleHTTPStatus, Fail, "GET %s failed (%s): %s", h.Path, obs.Error.Kind, obs.Error.Message)
		case obs.HTTP == nil:
			add(RuleHTTPStatus, Fail, "GET %s recorded no response", h.Path)
		case obs.HTTP.Status == h.ExpectStatus:
			add(RuleHTTPStatus, Pass, "GET %s returned %d", h.Path, obs.HTTP.Status)
		default:
			add(RuleHTTPStatus, Fail, "GET %s returned %d, expected %d", h.Path, obs.HTTP.Status, h.ExpectStatus)
		}
	}

	decision := Pass
	for _, f := range findings {
		if f.Status == Fail {
			decision = Fail
		}
	}
	return Result{Decision: decision, Findings: findings}
}

func evaluateSPIFFEIdentity(e profile.Endpoint, tlsState *probe.TLSState, add func(string, Status, string, ...any)) {
	if e.SPIFFEID == "" && e.SPIFFETrustDomain == "" {
		return
	}
	if tlsState == nil || len(tlsState.VerifiedChain) == 0 {
		add(RuleSPIFFEIdentity, Skip, "not evaluated: no verified peer certificate")
		return
	}
	certificate := tlsState.VerifiedChain[0]
	matchedURI, matched := spiffe.Match(certificate.URISANs, e.SPIFFEID, e.SPIFFETrustDomain)
	if matched {
		if e.SPIFFEID != "" {
			add(RuleSPIFFEIdentity, Pass, "verified exact SPIFFE ID %q", matchedURI)
		} else {
			add(RuleSPIFFEIdentity, Pass, "verified SPIFFE trust domain %q via %q", e.SPIFFETrustDomain, matchedURI)
		}
		return
	}
	if e.SPIFFEID != "" {
		add(RuleSPIFFEIdentity, Fail, "verified certificate URI SANs %q do not contain exact SPIFFE ID %q",
			certificate.URISANs, e.SPIFFEID)
	} else {
		add(RuleSPIFFEIdentity, Fail, "verified certificate URI SANs %q do not match SPIFFE trust domain %q",
			certificate.URISANs, e.SPIFFETrustDomain)
	}
}

func evaluateReplicas(e profile.Endpoint, obs probe.Observation, now time.Time) Result {
	type aggregate struct {
		status   Status
		messages []string
	}
	var order []string
	rules := make(map[string]*aggregate)
	for _, replica := range obs.Replicas {
		replicaObservation := probe.Observation{
			Endpoint: obs.Endpoint, Address: replica.Address, ServerName: obs.ServerName,
			StartedAt: obs.StartedAt, Timings: replica.Timings, TLS: replica.TLS,
			HTTP: replica.HTTP, Error: replica.Error,
		}
		result := Evaluate(e, replicaObservation, now)
		for _, finding := range result.Findings {
			entry, exists := rules[finding.Rule]
			if !exists {
				entry = &aggregate{status: finding.Status}
				rules[finding.Rule] = entry
				order = append(order, finding.Rule)
			}
			if finding.Status == Fail || entry.status != Fail && finding.Status == Skip {
				entry.status = finding.Status
			}
			entry.messages = append(entry.messages, fmt.Sprintf("%s: %s", replica.Address, finding.Message))
		}
	}
	findings := make([]Finding, 0, len(order)+1)
	for _, rule := range order {
		entry := rules[rule]
		findings = append(findings, Finding{Rule: rule, Status: entry.status, Message: strings.Join(entry.messages, "; ")})
	}
	findings = append(findings, replicaConsistency(obs.Replicas))
	decision := Pass
	for _, finding := range findings {
		if finding.Status == Fail {
			decision = Fail
			break
		}
	}
	return Result{Decision: decision, Findings: findings}
}

func replicaConsistency(replicas []probe.ReplicaObservation) Finding {
	if len(replicas) < 2 {
		return Finding{Rule: RuleReplicaConsistency, Status: Pass, Message: "one resolved replica"}
	}
	var baseline *probe.TLSState
	baselineAddress := ""
	for _, replica := range replicas {
		if replica.TLS == nil || len(replica.TLS.VerifiedChain) == 0 {
			return Finding{Rule: RuleReplicaConsistency, Status: Skip, Message: "not evaluated: one or more replicas lack verified TLS evidence"}
		}
		if baseline == nil {
			baseline, baselineAddress = replica.TLS, replica.Address
			continue
		}
		if !sameReplicaTLS(baseline, replica.TLS) {
			return Finding{Rule: RuleReplicaConsistency, Status: Fail,
				Message: fmt.Sprintf("TLS evidence differs between %s and %s", baselineAddress, replica.Address)}
		}
	}
	return Finding{Rule: RuleReplicaConsistency, Status: Pass, Message: fmt.Sprintf("%d replicas have consistent TLS evidence", len(replicas))}
}

func sameReplicaTLS(a, b *probe.TLSState) bool {
	if a.Version != b.Version || a.CipherSuite != b.CipherSuite || a.ALPN != b.ALPN ||
		a.KeyExchangeGroup != b.KeyExchangeGroup || len(a.VerifiedChain) != len(b.VerifiedChain) {
		return false
	}
	for i := range a.VerifiedChain {
		if a.VerifiedChain[i].SHA256 != b.VerifiedChain[i].SHA256 {
			return false
		}
	}
	return true
}

func evaluateLifecycle(e profile.Endpoint, tlsState *probe.TLSState, now time.Time, add func(string, Status, string, ...any)) {
	var lifecycle *probe.Lifecycle
	if tlsState != nil {
		lifecycle = tlsState.Lifecycle
	}
	if e.Policy.RequireOCSPStaple {
		switch {
		case tlsState == nil:
			add(RuleOCSPStaple, Skip, skipped)
		case lifecycle == nil || !currentRevocation(&lifecycle.Staple, now) || lifecycle.Staple.Status != "good":
			add(RuleOCSPStaple, Fail, "no authenticated, current OCSP staple with good status")
		default:
			add(RuleOCSPStaple, Pass, "authenticated, current OCSP staple has good status")
		}
	}
	if min := e.Policy.MinOCSPRemainingValidity; min.IsSet() {
		switch {
		case tlsState == nil:
			add(RuleOCSPRemainingValidity, Skip, skipped)
		case lifecycle == nil || !currentRevocation(&lifecycle.Staple, now) || lifecycle.Staple.Status != "good":
			add(RuleOCSPRemainingValidity, Fail, "no authenticated, current OCSP staple with good status and next_update")
		case lifecycle.Staple.NextUpdate.Sub(now) < min.Duration:
			add(RuleOCSPRemainingValidity, Fail, "OCSP staple remaining validity is below %s", min.Duration)
		default:
			add(RuleOCSPRemainingValidity, Pass, "OCSP staple meets minimum remaining validity %s", min.Duration)
		}
	}
	if e.Revocation.Mode == "ocsp" || e.Revocation.Mode == "crl" {
		switch {
		case tlsState == nil:
			add(RuleActiveRevocation, Skip, skipped)
		case lifecycle == nil || lifecycle.Active == nil:
			add(RuleActiveRevocation, Fail, "active revocation evidence unavailable")
		case !currentRevocation(lifecycle.Active, now) || lifecycle.Active.Status != "good":
			add(RuleActiveRevocation, Fail, "active %s check did not establish good status: %s %s", e.Revocation.Mode, lifecycle.Active.Status, lifecycle.Active.Error)
		default:
			add(RuleActiveRevocation, Pass, "active %s check established good status", e.Revocation.Mode)
		}
	}
	if e.Policy.ForbidRevokedStatus {
		if tlsState == nil {
			add(RuleRevocationStatus, Skip, skipped)
		} else if lifecycle == nil {
			add(RuleRevocationStatus, Fail, "revocation evidence unavailable")
		} else {
			good, revoked := false, false
			for _, evidence := range []*probe.RevocationEvidence{&lifecycle.Staple, lifecycle.Active} {
				if currentRevocation(evidence, now) {
					good = good || evidence.Status == "good"
					revoked = revoked || evidence.Status == "revoked"
				}
			}
			switch {
			case revoked:
				add(RuleRevocationStatus, Fail, "authenticated revocation evidence reports revoked")
			case !good:
				add(RuleRevocationStatus, Fail, "no authenticated, current good revocation status")
			default:
				add(RuleRevocationStatus, Pass, "authenticated, current revocation evidence reports good")
			}
		}
	}
	if min := e.Policy.MinSCTCount; min > 0 {
		switch {
		case tlsState == nil:
			add(RuleMinSCTCount, Skip, skipped)
		case lifecycle == nil || lifecycle.SCTError != "":
			add(RuleMinSCTCount, Fail, "embedded SCT evidence unavailable or malformed")
		case len(lifecycle.SCTTimestamps) < min:
			add(RuleMinSCTCount, Fail, "found %d embedded SCTs, minimum %d", len(lifecycle.SCTTimestamps), min)
		default:
			add(RuleMinSCTCount, Pass, "found %d embedded SCTs, minimum %d (signatures not verified)", len(lifecycle.SCTTimestamps), min)
		}
	}
}

func currentRevocation(evidence *probe.RevocationEvidence, now time.Time) bool {
	return evidence != nil && evidence.Valid && evidence.ThisUpdate != nil && evidence.NextUpdate != nil &&
		!evidence.ThisUpdate.After(now) && evidence.NextUpdate.After(now)
}

func hasForwardSecrecy(version, cipherSuite, group string) bool {
	if version == profile.TLS13 {
		return group != ""
	}
	return strings.HasPrefix(cipherSuite, "TLS_ECDHE_") || strings.HasPrefix(cipherSuite, "TLS_DHE_")
}

// nonRoot returns the verified chain without its trust anchor. A directly
// trusted leaf is always kept so key rules still see it.
func nonRoot(chain []probe.Certificate) []probe.Certificate {
	if len(chain) <= 1 {
		return chain
	}
	return chain[:len(chain)-1]
}

func evaluateChain(p profile.Policy, tlsState *probe.TLSState, add func(string, Status, string, ...any)) {
	verified := tlsState != nil && len(tlsState.VerifiedChain) > 0

	if allowed := p.AllowedPublicKeyAlgorithms; len(allowed) > 0 {
		if !verified {
			add(RulePublicKeyAlgorithm, Skip, skipped)
		} else {
			var bad []string
			for _, c := range nonRoot(tlsState.VerifiedChain) {
				if !slices.Contains(allowed, c.PublicKeyAlgorithm) {
					bad = append(bad, fmt.Sprintf("%q uses %s", c.Subject, c.PublicKeyAlgorithm))
				}
			}
			if len(bad) > 0 {
				add(RulePublicKeyAlgorithm, Fail, "%s; allowed %s", strings.Join(bad, ", "), strings.Join(allowed, ", "))
			} else {
				add(RulePublicKeyAlgorithm, Pass, "non-root certificates use allowed algorithms (%s)", strings.Join(allowed, ", "))
			}
		}
	}

	if minBits := p.MinRSABits; minBits > 0 {
		if !verified {
			add(RuleMinRSABits, Skip, skipped)
		} else {
			var bad []string
			checked := 0
			for _, c := range nonRoot(tlsState.VerifiedChain) {
				if c.PublicKeyAlgorithm != profile.KeyRSA {
					continue
				}
				checked++
				if c.PublicKeySize < minBits {
					bad = append(bad, fmt.Sprintf("%q has %d bits", c.Subject, c.PublicKeySize))
				}
			}
			switch {
			case len(bad) > 0:
				add(RuleMinRSABits, Fail, "%s; minimum %d", strings.Join(bad, ", "), minBits)
			case checked == 0:
				add(RuleMinRSABits, Pass, "no non-root RSA keys; minimum %d not applicable", minBits)
			default:
				add(RuleMinRSABits, Pass, "%d non-root RSA key(s) meet minimum %d bits", checked, minBits)
			}
		}
	}

	if p.RequireSentIntermediates {
		if !verified {
			add(RuleSentIntermediates, Skip, skipped)
		} else if tlsState.DidResume != nil && *tlsState.DidResume {
			add(RuleSentIntermediates, Fail, "cannot verify sent intermediates on a resumed session; disable session resumption")
		} else {
			// Self-issued certificates are roots; everything else above the
			// leaf must come from the server, not from the local trust file.
			var missing []string
			for _, c := range tlsState.VerifiedChain[1:] {
				if c.Subject != c.Issuer && (c.SentByPeer == nil || !*c.SentByPeer) {
					missing = append(missing, fmt.Sprintf("%q", c.Subject))
				}
			}
			if len(missing) > 0 {
				add(RuleSentIntermediates, Fail, "intermediate %s was supplied locally, not sent by the server", strings.Join(missing, ", "))
			} else {
				add(RuleSentIntermediates, Pass, "server sent %d certificate(s) including every intermediate", tlsState.PeerCertificatesCount)
			}
		}
	}

	if pins := p.PinnedSPKISHA256; len(pins) > 0 {
		if !verified {
			add(RuleSPKIPin, Skip, skipped)
		} else {
			matched := ""
			for _, c := range tlsState.VerifiedChain {
				if slices.Contains(pins, c.SPKISHA256) {
					matched = c.Subject
					break
				}
			}
			if matched != "" {
				add(RuleSPKIPin, Pass, "public key of %q matches a pin", matched)
			} else {
				add(RuleSPKIPin, Fail, "no verified-chain public key matches any of %d pin(s)", len(pins))
			}
		}
	}
}
