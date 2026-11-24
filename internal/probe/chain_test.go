package probe

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/testpki"
)

func chainLab(t *testing.T) (*testpki.CA, *testpki.CA) {
	root := testpki.NewRoot(t, testpki.CAOptions{Name: "chain root", MaxPathLen: 1})
	return root, root.Intermediate(testpki.CAOptions{Name: "chain intermediate"})
}

func sentFlags(chain []Certificate) []bool {
	flags := make([]bool, 0, len(chain))
	for _, c := range chain {
		flags = append(flags, c.SentByPeer != nil && *c.SentByPeer)
	}
	return flags
}

func TestRunRecordsChainAnatomy(t *testing.T) {
	root, intermediate := chainLab(t)
	l := &lab{ca: root, dir: t.TempDir()}
	leaf := intermediate.Localhost(time.Time{})
	obs := observe(t, l.endpoint(t, l.serve(t, leaf, nil)))
	if obs.Error != nil {
		t.Fatalf("unexpected error: %+v", obs.Error)
	}
	chain := obs.TLS.VerifiedChain
	if obs.TLS.PeerCertificatesCount != 2 || len(chain) != 3 {
		t.Fatalf("peer certificates = %d, verified chain = %+v", obs.TLS.PeerCertificatesCount, chain)
	}
	if got := sentFlags(chain); !slices.Equal(got, []bool{true, true, false}) {
		t.Errorf("sent_by_peer = %v", got)
	}
	l0, mid, anchor := chain[0], chain[1], chain[2]
	if l0.PublicKeyAlgorithm != "ECDSA" || l0.PublicKeySize != 256 || l0.PublicKeyCurve != "P-256" ||
		l0.SignatureAlgorithm != "ECDSA-SHA256" || l0.IsCA || l0.MaxPathLen != nil ||
		!slices.Equal(l0.KeyUsage, []string{"digital_signature"}) ||
		!slices.Equal(l0.ExtKeyUsage, []string{"server_auth"}) {
		t.Errorf("leaf anatomy = %+v", l0)
	}
	if len(l0.SPKISHA256) != 64 || l0.SPKISHA256 == l0.SHA256 {
		t.Errorf("leaf spki_sha256 = %q", l0.SPKISHA256)
	}
	if !mid.IsCA || mid.MaxPathLen == nil || *mid.MaxPathLen != 0 || !slices.Equal(mid.KeyUsage, []string{"cert_sign"}) ||
		mid.SubjectKeyID == "" || l0.AuthorityKeyID != mid.SubjectKeyID || mid.AuthorityKeyID != anchor.SubjectKeyID {
		t.Errorf("key identifiers do not link the chain: leaf=%+v intermediate=%+v root=%+v", l0, mid, anchor)
	}
	if anchor.MaxPathLen == nil || *anchor.MaxPathLen != 1 {
		t.Errorf("root max_path_len = %v", anchor.MaxPathLen)
	}
}

func TestRunRecordsKeyAlgorithms(t *testing.T) {
	for _, tt := range []struct {
		name      string
		key       testpki.KeyType
		algorithm string
		size      int
		curve     string
		signature string
	}{
		{"rsa", testpki.RSA2048, "RSA", 2048, "", "ECDSA-SHA256"},
		{"p384", testpki.ECDSAP384, "ECDSA", 384, "P-384", "ECDSA-SHA256"},
		{"ed25519", testpki.Ed25519, "Ed25519", 256, "", "ECDSA-SHA256"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newLab(t)
			leaf := l.ca.Issue(testpki.Options{
				CommonName: tt.name, DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth, Key: tt.key,
			})
			obs := observe(t, l.endpoint(t, l.serve(t, leaf, nil)))
			if obs.Error != nil {
				t.Fatalf("unexpected error: %+v", obs.Error)
			}
			c := obs.TLS.VerifiedChain[0]
			if c.PublicKeyAlgorithm != tt.algorithm || c.PublicKeySize != tt.size ||
				c.PublicKeyCurve != tt.curve || c.SignatureAlgorithm != tt.signature {
				t.Errorf("anatomy = %+v", c)
			}
		})
	}
	t.Run("rsa-signed", func(t *testing.T) {
		root := testpki.NewRoot(t, testpki.CAOptions{Name: "rsa root", Key: testpki.RSA2048})
		l := &lab{ca: root, dir: t.TempDir()}
		obs := observe(t, l.endpoint(t, l.serve(t, root.Localhost(time.Time{}), nil)))
		if obs.Error != nil || obs.TLS.VerifiedChain[0].SignatureAlgorithm != "SHA256-RSA" {
			t.Fatalf("observation = %+v / %+v", obs.TLS, obs.Error)
		}
	})
}

func TestRunMissingIntermediate(t *testing.T) {
	root, intermediate := chainLab(t)
	leaf := intermediate.Localhost(time.Time{})
	l := &lab{ca: root, dir: t.TempDir()}
	addr := l.serve(t, leaf, func(c *tls.Config) { c.Certificates = []tls.Certificate{leaf.LeafOnly()} })

	t.Run("root-only trust rejects", func(t *testing.T) {
		obs := observe(t, l.endpoint(t, addr))
		wantFailure(t, obs, StageHandshake, KindUnknownAuthority)
		if len(obs.Error.UnverifiedCertificates) != 1 || obs.Error.UnverifiedCertificates[0].SentByPeer != nil {
			t.Errorf("unverified certificates = %+v", obs.Error.UnverifiedCertificates)
		}
	})
	t.Run("locally supplied intermediate masks it", func(t *testing.T) {
		e := l.endpoint(t, addr)
		e.Trust.CAFile = testpki.WriteFile(t, t.TempDir(), "bundle.pem", append(append([]byte(nil), root.RootPEM...), intermediate.CertPEM...))
		obs := observe(t, e)
		if obs.Error != nil {
			t.Fatalf("unexpected error: %+v", obs.Error)
		}
		// The intermediate is an anchor here, so the chain stops at it.
		if obs.TLS.PeerCertificatesCount != 1 || !slices.Equal(sentFlags(obs.TLS.VerifiedChain), []bool{true, false}) {
			t.Errorf("peer certificates = %d, chain = %+v", obs.TLS.PeerCertificatesCount, obs.TLS.VerifiedChain)
		}
	})
}

func TestRunClassifiesChainConstraintViolations(t *testing.T) {
	root, intermediate := chainLab(t)
	subCA := intermediate.Intermediate(testpki.CAOptions{Name: "too deep"})
	constrained := root.Intermediate(testpki.CAOptions{Name: "lab.test only", PermittedDNS: []string{"lab.test"}})
	l := &lab{ca: root, dir: t.TempDir()}
	for _, tt := range []struct {
		name string
		leaf *testpki.Leaf
		kind string
	}{
		{"path length", subCA.Localhost(time.Time{}), KindPathLength},
		{"name constraint", constrained.Issue(testpki.Options{
			CommonName: "outside", DNSNames: []string{"localhost"},
			IPs: []net.IP{net.IPv4(127, 0, 0, 1)}, Usage: x509.ExtKeyUsageServerAuth,
		}), KindNameConstraint},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantFailure(t, observe(t, l.endpoint(t, l.serve(t, tt.leaf, nil))), StageHandshake, tt.kind)
		})
	}
}
