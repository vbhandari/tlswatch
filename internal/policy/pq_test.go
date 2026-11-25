package policy

import (
	"testing"

	"github.com/vbhandari/tlswatch/internal/probe"
)

func TestPQAndChainSizePolicy(t *testing.T) {
	e := endpoint()
	e.Policy.RequirePQKeyExchange = true
	max := 100
	e.Policy.MaxChainBytes = &max
	obs := healthy()
	obs.TLS.KeyExchangeClass = "post_quantum_hybrid"
	obs.TLS.VerifiedChainBytes = &max
	got := statuses(Evaluate(e, obs, now))
	if got[RulePQKeyExchange] != Pass || got[RuleMaxChainBytes] != Pass {
		t.Fatalf("threshold results = %v", got)
	}
	obs.TLS.KeyExchangeClass = "classical"
	oversized := 101
	obs.TLS.VerifiedChainBytes = &oversized
	got = statuses(Evaluate(e, obs, now))
	if got[RulePQKeyExchange] != Fail || got[RuleMaxChainBytes] != Fail {
		t.Fatalf("violations = %v", got)
	}
	obs.TLS.KeyExchangeClass = ""
	obs.TLS.VerifiedChainBytes = nil
	got = statuses(Evaluate(e, obs, now))
	if got[RulePQKeyExchange] != Fail || got[RuleMaxChainBytes] != Fail {
		t.Fatalf("missing evidence = %v", got)
	}
	obs.TLS = (*probe.TLSState)(nil)
	got = statuses(Evaluate(e, obs, now))
	if got[RulePQKeyExchange] != Skip || got[RuleMaxChainBytes] != Skip {
		t.Fatalf("failed handshake = %v", got)
	}
}
