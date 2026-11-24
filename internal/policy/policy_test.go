package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/profile"
)

var now = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

func endpoint() profile.Endpoint {
	return profile.Endpoint{
		Name: "lab", ServerName: "localhost",
		HTTP: &profile.HTTP{Path: "/healthz", ExpectStatus: 200},
		Policy: profile.Policy{
			MinTLSVersion:        profile.TLS13,
			MinRemainingValidity: profile.NewDuration(24 * time.Hour),
		},
	}
}

func healthy() probe.Observation {
	return probe.Observation{
		ServerName: "localhost",
		TLS: &probe.TLSState{Version: profile.TLS13, VerifiedChain: []probe.Certificate{
			{Subject: "CN=leaf", NotAfter: now.Add(30 * 24 * time.Hour)},
			{Subject: "CN=root", NotAfter: now.Add(365 * 24 * time.Hour)},
		}},
		HTTP: &probe.HTTPResult{Path: "/healthz", Status: 200},
	}
}

func statuses(r Result) map[string]Status {
	m := make(map[string]Status)
	for _, f := range r.Findings {
		m[f.Rule] = f.Status
	}
	return m
}

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(*profile.Endpoint, *probe.Observation)
		decision Status
		want     map[string]Status
	}{
		{
			name:     "all rules pass",
			decision: Pass,
			want:     map[string]Status{RuleServerVerified: Pass, RuleMinTLSVersion: Pass, RuleMinRemainingValidity: Pass, RuleHTTPStatus: Pass},
		},
		{
			name:     "TLS 1.2 below minimum",
			mutate:   func(_ *profile.Endpoint, o *probe.Observation) { o.TLS.Version = profile.TLS12 },
			decision: Fail,
			want:     map[string]Status{RuleMinTLSVersion: Fail},
		},
		{
			name: "TLS 1.2 allowed by policy",
			mutate: func(e *profile.Endpoint, o *probe.Observation) {
				e.Policy.MinTLSVersion, o.TLS.Version = profile.TLS12, profile.TLS12
			},
			decision: Pass,
			want:     map[string]Status{RuleMinTLSVersion: Pass},
		},
		{
			name: "intermediate expires first",
			mutate: func(_ *profile.Endpoint, o *probe.Observation) {
				o.TLS.VerifiedChain[1].NotAfter = now.Add(time.Hour)
			},
			decision: Fail,
			want:     map[string]Status{RuleMinRemainingValidity: Fail},
		},
		{
			name:     "validity rule not configured",
			mutate:   func(e *profile.Endpoint, o *probe.Observation) { e.Policy.MinRemainingValidity = profile.Duration{} },
			decision: Pass,
			want:     map[string]Status{RuleMinRemainingValidity: ""},
		},
		{
			name:     "unexpected HTTP status",
			mutate:   func(_ *profile.Endpoint, o *probe.Observation) { o.HTTP.Status = 403 },
			decision: Fail,
			want:     map[string]Status{RuleServerVerified: Pass, RuleHTTPStatus: Fail},
		},
		{
			name: "HTTP stage failed after verified handshake",
			mutate: func(_ *profile.Endpoint, o *probe.Observation) {
				o.HTTP = nil
				o.Error = &probe.Failure{Stage: probe.StageHTTP, Kind: probe.KindTLSAlert, Message: "certificate required"}
			},
			decision: Fail,
			want:     map[string]Status{RuleServerVerified: Pass, RuleHTTPStatus: Fail},
		},
		{
			name:     "no HTTP check configured",
			mutate:   func(e *profile.Endpoint, o *probe.Observation) { e.HTTP, o.HTTP = nil, nil },
			decision: Pass,
			want:     map[string]Status{RuleHTTPStatus: ""},
		},
		{
			name: "handshake failure skips dependent rules",
			mutate: func(_ *profile.Endpoint, o *probe.Observation) {
				o.TLS, o.HTTP = nil, nil
				o.Error = &probe.Failure{Stage: probe.StageHandshake, Kind: probe.KindUnknownAuthority, Message: "unknown authority"}
			},
			decision: Fail,
			want:     map[string]Status{RuleServerVerified: Fail, RuleMinTLSVersion: Skip, RuleMinRemainingValidity: Skip, RuleHTTPStatus: Skip},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, obs := endpoint(), healthy()
			if tt.mutate != nil {
				tt.mutate(&e, &obs)
			}
			got := Evaluate(e, obs, now)
			if got.Decision != tt.decision {
				t.Errorf("decision = %s, want %s; findings %+v", got.Decision, tt.decision, got.Findings)
			}
			s := statuses(got)
			for rule, want := range tt.want {
				if s[rule] != want {
					t.Errorf("%s = %q, want %q", rule, s[rule], want)
				}
			}
		})
	}
}

func TestEvaluateMessagesExplainEvidence(t *testing.T) {
	obs := healthy()
	obs.TLS.VerifiedChain[0].NotAfter = now.Add(2 * time.Hour)
	got := Evaluate(endpoint(), obs, now)
	for _, f := range got.Findings {
		if f.Rule == RuleMinRemainingValidity && !strings.Contains(f.Message, `"CN=leaf" expires in 2h0m0s`) {
			t.Errorf("message = %q", f.Message)
		}
	}
}

func TestEvaluateChainRules(t *testing.T) {
	sent, local := true, false
	pin := strings.Repeat("ab", 32)
	chain := func() probe.Observation {
		o := healthy()
		o.TLS.PeerCertificatesCount = 2
		o.TLS.VerifiedChain = []probe.Certificate{
			{Subject: "CN=leaf", Issuer: "CN=mid", PublicKeyAlgorithm: "ECDSA", PublicKeySize: 256, SPKISHA256: strings.Repeat("01", 32), SentByPeer: &sent, NotAfter: now.Add(30 * 24 * time.Hour)},
			{Subject: "CN=mid", Issuer: "CN=root", PublicKeyAlgorithm: "RSA", PublicKeySize: 3072, SPKISHA256: pin, SentByPeer: &sent, NotAfter: now.Add(90 * 24 * time.Hour)},
			{Subject: "CN=root", Issuer: "CN=root", PublicKeyAlgorithm: "RSA", PublicKeySize: 1024, SPKISHA256: strings.Repeat("02", 32), SentByPeer: &local, NotAfter: now.Add(365 * 24 * time.Hour)},
		}
		return o
	}
	configured := func(e *profile.Endpoint) {
		e.Policy.AllowedPublicKeyAlgorithms = []string{"ECDSA", "RSA"}
		e.Policy.MinRSABits = 2048
		e.Policy.RequireSentIntermediates = true
		e.Policy.PinnedSPKISHA256 = []string{pin}
	}
	all := func(s Status) map[string]Status {
		return map[string]Status{RulePublicKeyAlgorithm: s, RuleMinRSABits: s, RuleSentIntermediates: s, RuleSPKIPin: s}
	}
	tests := []struct {
		name     string
		mutate   func(*profile.Endpoint, *probe.Observation)
		decision Status
		want     map[string]Status
	}{
		{"unconfigured rules are absent", func(e *profile.Endpoint, _ *probe.Observation) { e.Policy = endpoint().Policy }, Pass, all("")},
		// The 1024-bit RSA root is the trust anchor, so it is out of scope.
		{"all pass and anchor is ignored", nil, Pass, all(Pass)},
		{"disallowed leaf algorithm", func(e *profile.Endpoint, _ *probe.Observation) {
			e.Policy.AllowedPublicKeyAlgorithms = []string{"RSA"}
		}, Fail, map[string]Status{RulePublicKeyAlgorithm: Fail}},
		{"weak intermediate RSA", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS.VerifiedChain[1].PublicKeySize = 1024
		}, Fail, map[string]Status{RuleMinRSABits: Fail}},
		{"intermediate supplied locally", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS.PeerCertificatesCount = 1
			o.TLS.VerifiedChain = o.TLS.VerifiedChain[:2]
			o.TLS.VerifiedChain[1].SentByPeer = &local
		}, Fail, map[string]Status{RuleSentIntermediates: Fail}},
		{"resumed session cannot verify sent intermediates", func(_ *profile.Endpoint, o *probe.Observation) {
			resumed := true
			o.TLS.DidResume = &resumed
		}, Fail, map[string]Status{RuleSentIntermediates: Fail}},
		{"pin matches nothing", func(e *profile.Endpoint, _ *probe.Observation) {
			e.Policy.PinnedSPKISHA256 = []string{strings.Repeat("ff", 32)}
		}, Fail, map[string]Status{RuleSPKIPin: Fail}},
		{"handshake failure skips", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS, o.HTTP = nil, nil
			o.Error = &probe.Failure{Stage: probe.StageHandshake, Kind: probe.KindUnknownAuthority}
		}, Fail, all(Skip)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, obs := endpoint(), chain()
			configured(&e)
			if tt.mutate != nil {
				tt.mutate(&e, &obs)
			}
			got := Evaluate(e, obs, now)
			if got.Decision != tt.decision {
				t.Errorf("decision = %s, want %s; findings %+v", got.Decision, tt.decision, got.Findings)
			}
			s := statuses(got)
			for rule, want := range tt.want {
				if s[rule] != want {
					t.Errorf("%s = %q, want %q", rule, s[rule], want)
				}
			}
		})
	}
}

func TestEvaluateHandshakePostureRules(t *testing.T) {
	configured := func() (profile.Endpoint, probe.Observation) {
		e, obs := endpoint(), healthy()
		e.Policy.ExpectedALPN = "h2"
		e.Policy.AllowedCipherSuites = []string{"TLS_AES_128_GCM_SHA256"}
		e.Policy.RequireForwardSecrecy = true
		e.Policy.MaxHandshakeDuration = profile.NewDuration(10 * time.Millisecond)
		obs.TLS.ALPN = "h2"
		obs.TLS.CipherSuite = "TLS_AES_128_GCM_SHA256"
		obs.TLS.KeyExchangeGroup = "X25519"
		ms := float64(5)
		obs.Timings = &probe.Timings{HandshakeMS: &ms}
		return e, obs
	}
	all := map[string]Status{
		RuleExpectedALPN: Pass, RuleAllowedCipherSuite: Pass,
		RuleForwardSecrecy: Pass, RuleMaxHandshakeDuration: Pass,
	}
	tests := []struct {
		name   string
		mutate func(*profile.Endpoint, *probe.Observation)
		want   map[string]Status
	}{
		{"all pass", nil, all},
		{"wrong ALPN", func(_ *profile.Endpoint, o *probe.Observation) { o.TLS.ALPN = "http/1.1" },
			map[string]Status{RuleExpectedALPN: Fail}},
		{"disallowed cipher suite", func(_ *profile.Endpoint, o *probe.Observation) { o.TLS.CipherSuite = "TLS_AES_256_GCM_SHA384" },
			map[string]Status{RuleAllowedCipherSuite: Fail}},
		{"TLS 1.3 without a negotiated group has no forward secrecy", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS.KeyExchangeGroup = ""
		}, map[string]Status{RuleForwardSecrecy: Fail}},
		{"TLS 1.2 static RSA has no forward secrecy", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS.Version = profile.TLS12
			o.TLS.CipherSuite = "TLS_RSA_WITH_AES_128_GCM_SHA256"
		}, map[string]Status{RuleForwardSecrecy: Fail}},
		{"TLS 1.2 ephemeral exchange has forward secrecy", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS.Version = profile.TLS12
			o.TLS.CipherSuite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		}, map[string]Status{RuleForwardSecrecy: Pass}},
		{"slow handshake", func(_ *profile.Endpoint, o *probe.Observation) {
			ms := float64(11)
			o.Timings.HandshakeMS = &ms
		}, map[string]Status{RuleMaxHandshakeDuration: Fail}},
		{"fractional handshake within limit", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.MaxHandshakeDuration = profile.NewDuration(10500 * time.Microsecond)
			ms := 10.1
			o.Timings.HandshakeMS = &ms
		}, map[string]Status{RuleMaxHandshakeDuration: Pass}},
		{"fractional handshake above limit", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.MaxHandshakeDuration = profile.NewDuration(10500 * time.Microsecond)
			ms := 10.6
			o.Timings.HandshakeMS = &ms
		}, map[string]Status{RuleMaxHandshakeDuration: Fail}},
		{"missing evidence skips handshake rules", func(_ *profile.Endpoint, o *probe.Observation) {
			o.TLS, o.Timings = nil, nil
		}, map[string]Status{
			RuleExpectedALPN: Skip, RuleAllowedCipherSuite: Skip,
			RuleForwardSecrecy: Skip, RuleMaxHandshakeDuration: Skip,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, obs := configured()
			if tt.mutate != nil {
				tt.mutate(&e, &obs)
			}
			got := Evaluate(e, obs, now)
			s := statuses(got)
			for rule, want := range tt.want {
				if s[rule] != want {
					t.Errorf("%s = %q, want %q; findings %+v", rule, s[rule], want, got.Findings)
				}
			}
		})
	}
}
