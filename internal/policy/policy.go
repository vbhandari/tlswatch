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
	RuleServerVerified       = "server_verified"
	RuleMinTLSVersion        = "min_tls_version"
	RuleMinRemainingValidity = "min_remaining_validity"
	RuleHTTPStatus           = "http_status"
	RulePublicKeyAlgorithm   = "public_key_algorithm"
	RuleMinRSABits           = "min_rsa_bits"
	RuleSentIntermediates    = "sent_intermediates"
	RuleSPKIPin              = "spki_pin"
	RuleExpectedALPN         = "expected_alpn"
	RuleAllowedCipherSuite   = "allowed_cipher_suites"
	RuleForwardSecrecy       = "forward_secrecy"
	RuleMaxHandshakeDuration = "max_handshake_duration"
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
	var findings []Finding
	add := func(rule string, s Status, format string, args ...any) {
		findings = append(findings, Finding{Rule: rule, Status: s, Message: fmt.Sprintf(format, args...)})
	}
	tlsState := obs.TLS

	if tlsState != nil {
		add(RuleServerVerified, Pass, "server certificate verified for %q", obs.ServerName)
	} else if obs.Error != nil {
		add(RuleServerVerified, Fail, "%s failed (%s): %s", obs.Error.Stage, obs.Error.Kind, obs.Error.Message)
	} else {
		add(RuleServerVerified, Fail, "no TLS evidence was recorded")
	}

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

	if h := e.HTTP; h != nil {
		switch {
		case tlsState == nil:
			add(RuleHTTPStatus, Skip, skipped)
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
