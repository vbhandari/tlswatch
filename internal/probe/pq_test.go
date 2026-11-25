package probe

import (
	"context"
	"crypto/tls"
	"testing"
	"time"
)

func TestKeyExchangeModesAndHandshakeSizes(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	address := l.serve(t, leaf, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	})
	for _, tt := range []struct {
		mode, group, class string
	}{
		{"pq_preferred", "X25519MLKEM768", "post_quantum_hybrid"},
		{"classical", "X25519", "classical"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			e := l.endpoint(t, address)
			e.KeyExchange = tt.mode
			obs := observe(t, e)
			if obs.Error != nil {
				t.Fatal(obs.Error)
			}

			if obs.TLS.KeyExchangeGroup != tt.group || obs.TLS.KeyExchangeClass != tt.class {
				t.Fatalf("group/class = %s/%s", obs.TLS.KeyExchangeGroup, obs.TLS.KeyExchangeClass)
			}
			if obs.TLS.PeerChainBytes == nil || *obs.TLS.PeerChainBytes != len(leaf.Cert.Raw) ||
				obs.TLS.VerifiedChainBytes == nil || *obs.TLS.VerifiedChainBytes != len(leaf.Cert.Raw)+len(l.ca.Cert.Raw) {
				t.Fatalf("chain sizes = %+v", obs.TLS)
			}
			if obs.Timings.HandshakeRXBytes == nil || *obs.Timings.HandshakeRXBytes <= 0 ||
				obs.Timings.HandshakeTXBytes == nil || *obs.Timings.HandshakeTXBytes <= 0 {
				t.Fatalf("handshake sizes = %+v", obs.Timings)
			}
		})
	}
}

func TestHandshakeByteCountsSurviveFailure(t *testing.T) {
	l := newLab(t)
	address := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	})
	e := l.endpoint(t, address)
	e.KeyExchange = "classical"
	obs := observe(t, e)
	if obs.Error == nil || obs.TLS != nil || obs.Timings.HandshakeTXBytes == nil ||
		*obs.Timings.HandshakeTXBytes <= 0 || obs.Timings.HandshakeRXBytes == nil {
		t.Fatalf("failed handshake evidence = %+v", obs)
	}
}

func TestPQPreferredFallsBackToClassicalServer(t *testing.T) {
	l := newLab(t)
	address := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519}
	})
	e := l.endpoint(t, address)
	e.KeyExchange = "pq_preferred"
	obs := observe(t, e)
	if obs.Error != nil || obs.TLS == nil || obs.TLS.KeyExchangeClass != "classical" {
		t.Fatalf("fallback observation = %+v", obs)
	}
}

func TestClassifyOtherHybridGroups(t *testing.T) {
	for _, group := range []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		t.Run(group.String(), func(t *testing.T) {
			l := newLab(t)
			address := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
				c.MinVersion = tls.VersionTLS13
				c.CurvePreferences = []tls.CurveID{group}
			})
			target, err := Prepare(l.endpoint(t, address))
			if err != nil {
				t.Fatal(err)
			}
			target.config.CurvePreferences = []tls.CurveID{group}
			obs := Run(context.Background(), target, nil)
			if obs.Error != nil || obs.TLS == nil || obs.TLS.KeyExchangeGroup != group.String() ||
				obs.TLS.KeyExchangeClass != "post_quantum_hybrid" {
				t.Fatalf("hybrid observation = %+v", obs)
			}
		})
	}
}
