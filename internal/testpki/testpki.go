// Package testpki issues disposable certificates for tests. It must never be
// used to produce material for real endpoints.
package testpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// KeyType selects the algorithm of a generated key pair.
type KeyType int

const (
	ECDSAP256 KeyType = iota
	ECDSAP384
	RSA2048
	RSA4096
	Ed25519
)

// NoPathLen leaves a CA's path length unconstrained.
const NoPathLen = -1

// CA is a disposable test certificate authority. For an intermediate, Chain
// holds the intermediate certificates from this CA up to, but excluding, the
// root; for a root it is empty.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
	Root    *x509.Certificate
	RootPEM []byte
	Chain   []*x509.Certificate
	t       testing.TB
}

// Leaf is an issued certificate with its private key. TLS presents the leaf
// followed by its issuer's intermediates, as a correctly configured server does.
type Leaf struct {
	Cert          *x509.Certificate
	CertPEM       []byte
	ChainPEM      []byte
	KeyPEM        []byte
	Intermediates []*x509.Certificate
	TLS           tls.Certificate
}

// Options shapes an issued leaf certificate.
type Options struct {
	CommonName            string
	DNSNames              []string
	IPs                   []net.IP
	URIs                  []*url.URL
	Usage                 x509.ExtKeyUsage
	NotBefore             time.Time
	NotAfter              time.Time
	Key                   KeyType
	OCSPServers           []string
	CRLDistributionPoints []string
	ExtraExtensions       []pkix.Extension
}

// CAOptions shapes a root or intermediate CA. MaxPathLen is the number of
// further intermediates allowed below this CA, or NoPathLen.
type CAOptions struct {
	Name         string
	Key          KeyType
	MaxPathLen   int
	PermittedDNS []string
	CRLSign      bool
}

// NewCA returns a fresh root CA that may only issue leaf certificates.
func NewCA(t testing.TB, name string) *CA {
	t.Helper()
	return NewRoot(t, CAOptions{Name: name})
}

// NewRoot returns a fresh self-signed root CA valid around the current time.
func NewRoot(t testing.TB, o CAOptions) *CA {
	t.Helper()
	key := newKey(t, o.Key)
	tmpl := caTemplate(t, o)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert := parse(t, der)
	certPEM := encode("CERTIFICATE", der)
	return &CA{Cert: cert, Key: key, CertPEM: certPEM, Root: cert, RootPEM: certPEM, t: t}
}

// Intermediate issues a subordinate CA. Its constraints are not checked at
// issuance, so tests can construct chains that verifiers must reject.
func (ca *CA) Intermediate(o CAOptions) *CA {
	t := ca.t
	t.Helper()
	key := newKey(t, o.Key)
	der, err := x509.CreateCertificate(rand.Reader, caTemplate(t, o), ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatalf("create intermediate CA: %v", err)
	}
	cert := parse(t, der)
	chain := append([]*x509.Certificate{cert}, ca.Chain...)
	return &CA{
		Cert: cert, Key: key, CertPEM: encode("CERTIFICATE", der),
		Root: ca.Root, RootPEM: ca.RootPEM, Chain: chain, t: t,
	}
}

// Pool returns a pool containing only the root anchor of this CA's chain.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Root)
	return pool
}

// Localhost issues a serverAuth certificate for localhost and loopback IPs.
func (ca *CA) Localhost(notAfter time.Time) *Leaf {
	return ca.Issue(Options{
		CommonName: "localhost test server",
		DNSNames:   []string{"localhost"},
		IPs:        []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		Usage:      x509.ExtKeyUsageServerAuth,
		NotAfter:   notAfter,
	})
}

// Client issues a clientAuth certificate.
func (ca *CA) Client(name string) *Leaf {
	return ca.Issue(Options{CommonName: name, Usage: x509.ExtKeyUsageClientAuth})
}

// Issue signs a leaf certificate.
func (ca *CA) Issue(o Options) *Leaf {
	t := ca.t
	t.Helper()
	if o.NotBefore.IsZero() {
		o.NotBefore = time.Now().Add(-time.Hour)
	}
	if o.NotAfter.IsZero() {
		o.NotAfter = time.Now().Add(24 * time.Hour)
	}
	key := newKey(t, o.Key)
	usage := x509.KeyUsageDigitalSignature
	if _, ok := key.(*rsa.PrivateKey); ok {
		usage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: o.CommonName},
		NotBefore:             o.NotBefore,
		NotAfter:              o.NotAfter,
		BasicConstraintsValid: true,
		KeyUsage:              usage,
		ExtKeyUsage:           []x509.ExtKeyUsage{o.Usage},
		DNSNames:              o.DNSNames,
		IPAddresses:           o.IPs,
		URIs:                  o.URIs,
		OCSPServer:            o.OCSPServers,
		CRLDistributionPoints: o.CRLDistributionPoints,
		ExtraExtensions:       o.ExtraExtensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatalf("issue certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &Leaf{
		Cert:          parse(t, der),
		CertPEM:       encode("CERTIFICATE", der),
		KeyPEM:        encode("PRIVATE KEY", keyDER),
		Intermediates: ca.Chain,
	}
	leaf.ChainPEM = append([]byte(nil), leaf.CertPEM...)
	leaf.TLS = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf.Cert}
	for _, c := range ca.Chain {
		leaf.ChainPEM = append(leaf.ChainPEM, encode("CERTIFICATE", c.Raw)...)
		leaf.TLS.Certificate = append(leaf.TLS.Certificate, c.Raw)
	}
	return leaf
}

// LeafOnly returns a TLS certificate that omits intermediates, reproducing a
// misconfigured server that sends only its own certificate.
func (l *Leaf) LeafOnly() tls.Certificate {
	c := l.TLS
	c.Certificate = c.Certificate[:1]
	return c
}

// WriteFile writes data to dir/name and returns the path.
func WriteFile(t testing.TB, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func caTemplate(t testing.TB, o CAOptions) *x509.Certificate {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: o.Name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		PermittedDNSDomains:   o.PermittedDNS,
	}
	if o.CRLSign {
		tmpl.KeyUsage |= x509.KeyUsageCRLSign
	}
	switch {
	case o.MaxPathLen == 0:
		tmpl.MaxPathLenZero = true
	case o.MaxPathLen > 0:
		tmpl.MaxPathLen = o.MaxPathLen
	default:
		tmpl.MaxPathLen = -1
	}
	return tmpl
}

func newKey(t testing.TB, kind KeyType) crypto.Signer {
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case ECDSAP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case RSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case RSA4096:
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	case Ed25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func parse(t testing.TB, der []byte) *x509.Certificate {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func serial(t testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

func encode(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}
