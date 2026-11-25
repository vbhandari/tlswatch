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

func TestLifecyclePolicy(t *testing.T) {
	before, after := now.Add(-time.Hour), now.Add(time.Hour)
	good := probe.RevocationEvidence{Valid: true, Status: "good", ThisUpdate: &before, NextUpdate: &after}
	tests := []struct {
		name   string
		change func(*profile.Endpoint, *probe.Observation)
		rule   string
		want   Status
	}{
		{"staple good", func(e *profile.Endpoint, o *probe.Observation) { e.Policy.RequireOCSPStaple = true }, RuleOCSPStaple, Pass},
		{"missing staple", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.RequireOCSPStaple = true
			o.TLS.Lifecycle.Staple.Valid = false
		}, RuleOCSPStaple, Fail},
		{"expired at evaluation", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.RequireOCSPStaple = true
			o.TLS.Lifecycle.Staple.NextUpdate = &before
		}, RuleOCSPStaple, Fail},
		{"validity exact threshold", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.MinOCSPRemainingValidity = profile.NewDuration(time.Hour)
		}, RuleOCSPRemainingValidity, Pass},
		{"validity over threshold", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.MinOCSPRemainingValidity = profile.NewDuration(time.Hour + time.Nanosecond)
		}, RuleOCSPRemainingValidity, Fail},
		{"active unavailable", func(e *profile.Endpoint, o *probe.Observation) { e.Revocation.Mode = "ocsp" }, RuleActiveRevocation, Fail},
		{"active good", func(e *profile.Endpoint, o *probe.Observation) {
			e.Revocation.Mode = "crl"
			o.TLS.Lifecycle.Active = &good
		}, RuleActiveRevocation, Pass},
		{"revoked beats good", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.ForbidRevokedStatus = true
			revoked := good
			revoked.Status = "revoked"
			o.TLS.Lifecycle.Active = &revoked
		}, RuleRevocationStatus, Fail},
		{"unknown not good", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.ForbidRevokedStatus = true
			o.TLS.Lifecycle.Staple.Status = "unknown"
		}, RuleRevocationStatus, Fail},
		{"SCT count", func(e *profile.Endpoint, o *probe.Observation) { e.Policy.MinSCTCount = 1 }, RuleMinSCTCount, Pass},
		{"SCT malformed", func(e *profile.Endpoint, o *probe.Observation) {
			e.Policy.MinSCTCount = 1
			o.TLS.Lifecycle.SCTError = "malformed"
		}, RuleMinSCTCount, Fail},
		{"missing handshake", func(e *profile.Endpoint, o *probe.Observation) { e.Policy.RequireOCSPStaple = true; o.TLS = nil }, RuleOCSPStaple, Skip},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, obs := endpoint(), healthy()
			obs.TLS.Lifecycle = &probe.Lifecycle{Staple: good, SCTTimestamps: []time.Time{now}}
			tt.change(&e, &obs)
			got := statuses(Evaluate(e, obs, now))[tt.rule]
			if got != tt.want {
				t.Fatalf("%s = %s, want %s", tt.rule, got, tt.want)
			}
		})
	}
}

func TestSPIFFEIdentityPolicy(t *testing.T) {
	tests := []struct {
		name        string
		id          string
		trustDomain string
		uris        []string
		want        Status
	}{
		{
			name: "exact ID", id: "spiffe://prod.example.org/ns/payments/sa/checkout",
			uris: []string{"spiffe://prod.example.org/ns/payments/sa/checkout"}, want: Pass,
		},
		{
			name: "trust domain", trustDomain: "prod.example.org",
			uris: []string{"spiffe://prod.example.org/ns/payments/sa/refunds"}, want: Pass,
		},
		{
			name: "exact ID mismatch", id: "spiffe://prod.example.org/ns/payments/sa/checkout",
			uris: []string{"spiffe://prod.example.org/ns/payments/sa/refunds"}, want: Fail,
		},
		{
			name: "trust domain suffix mismatch", trustDomain: "prod.example.org",
			uris: []string{"spiffe://prod.example.org.evil/ns/payments/sa/checkout"}, want: Fail,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, obs := endpoint(), healthy()
			e.SPIFFEID, e.SPIFFETrustDomain = tt.id, tt.trustDomain
			obs.TLS.VerifiedChain[0].URISANs = tt.uris
			if got := statuses(Evaluate(e, obs, now))[RuleSPIFFEIdentity]; got != tt.want {
				t.Fatalf("SPIFFE identity status = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestSPIFFEIdentityMismatchSkipsHTTPPolicy(t *testing.T) {
	e, obs := endpoint(), healthy()
	e.SPIFFEID = "spiffe://prod.example.org/ns/payments/sa/checkout"
	obs.TLS.VerifiedChain[0].URISANs = []string{"spiffe://prod.example.org/ns/payments/sa/other"}
	obs.TLS.SPIFFEIdentity = &probe.SPIFFEIdentity{
		Mode: "spiffe_id", Expected: e.SPIFFEID, Matched: false,
	}
	obs.Error = &probe.Failure{
		Stage: probe.StageIdentity, Kind: probe.KindSPIFFEIdentity,
		Message: "SPIFFE ID mismatch",
	}
	obs.HTTP = nil
	result := statuses(Evaluate(e, obs, now))
	if result[RuleSPIFFEIdentity] != Fail || result[RuleHTTPStatus] != Skip {
		t.Fatalf("SPIFFE/HTTP statuses = %+v", result)
	}
}

func TestEvaluateEveryReplicaAndConsistency(t *testing.T) {
	e := endpoint()
	e.Resolve = "all"
	e.Policy.MinRemainingValidity = profile.Duration{}
	future := now.Add(24 * time.Hour)
	base := healthy()
	base.Replicas = []probe.ReplicaObservation{
		{Address: "127.0.0.1:443", HTTP: &probe.HTTPResult{Path: "/healthz", Status: 200}, TLS: &probe.TLSState{Version: profile.TLS13, CipherSuite: "TLS_AES_128_GCM_SHA256", VerifiedChain: []probe.Certificate{{SHA256: "leaf-a", NotAfter: future}}}},
		{Address: "127.0.0.2:443", HTTP: &probe.HTTPResult{Path: "/healthz", Status: 200}, TLS: &probe.TLSState{Version: profile.TLS13, CipherSuite: "TLS_AES_128_GCM_SHA256", VerifiedChain: []probe.Certificate{{SHA256: "leaf-b", NotAfter: future}}}},
	}
	result := Evaluate(e, base, now)
	got := statuses(result)
	if result.Decision != Fail || got[RuleReplicaConsistency] != Fail {
		t.Fatalf("divergent replicas = %+v", result)
	}
	base.Replicas[1].TLS.VerifiedChain[0].SHA256 = "leaf-a"
	result = Evaluate(e, base, now)
	if result.Decision != Pass || statuses(result)[RuleReplicaConsistency] != Pass {
		t.Fatalf("consistent replicas = %+v", result)
	}
	base.Replicas[1].TLS = nil
	base.Replicas[1].Error = &probe.Failure{Stage: probe.StageHandshake, Kind: probe.KindCertificateExpired, Message: "expired"}
	result = Evaluate(e, base, now)
	if result.Decision != Fail || statuses(result)[RuleServerVerified] != Fail {
		t.Fatalf("failed replica did not fail endpoint = %+v", result)
	}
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
