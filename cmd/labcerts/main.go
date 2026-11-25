package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "labcerts: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("labcerts", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("out", filepath.Join("lab", "generated"), "new directory for disposable lab certificates and keys")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments; use -out to select a new directory")
	}
	if *out == "" {
		return errors.New("-out must not be empty")
	}
	if err := generate(*out, time.Now()); err != nil {
		return err
	}
	_, err := fmt.Fprintf(stdout, "Created disposable root CA, intermediate CA, localhost server, client, SPIFFE SVIDs, and invalid-chain fixture certificates in %s\nDo not install this CA into OS trust or commit private keys.\n", *out)
	return err
}

func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("generate certificate serial: %w", err)
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}

func generate(out string, now time.Time) error {
	// Reserve a new directory before writing anything; even an empty existing
	// directory is refused so a rerun cannot accidentally replace lab keys.
	if err := os.MkdirAll(filepath.Dir(out), 0700); err != nil {
		return fmt.Errorf("create output parent: %w", err)
	}
	if err := os.Mkdir(out, 0700); err != nil {
		return fmt.Errorf("create new output directory %q (existing paths are refused): %w", out, err)
	}
	if err := writeCertificates(out, now); err != nil {
		return fmt.Errorf("generation failed; %q may contain incomplete material, inspect and remove it before retrying: %w", out, err)
	}
	return nil
}

// fixturesDir holds deliberately invalid chains that verifiers must reject.
const fixturesDir = "fixtures"

type material struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func issue(tmpl *x509.Certificate, parent *material) (*material, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate %q key: %w", tmpl.Subject.CommonName, err)
	}
	if tmpl.SerialNumber, err = serialNumber(); err != nil {
		return nil, err
	}
	issuerCert, issuerKey := tmpl, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, fmt.Errorf("create %q certificate: %w", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse %q certificate: %w", tmpl.Subject.CommonName, err)
	}
	return &material{cert: cert, der: der, key: key}, nil
}

func spiffeURIs(values ...string) ([]*url.URL, error) {
	uris := make([]*url.URL, 0, len(values))
	for _, value := range values {
		uri, err := url.Parse(value)
		if err != nil {
			return nil, fmt.Errorf("parse SPIFFE URI %q: %w", value, err)
		}
		uris = append(uris, uri)
	}
	return uris, nil
}

func caTemplate(name string, now time.Time, maxPathLen int) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLen == 0,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func leafTemplate(name string, now time.Time, usage x509.ExtKeyUsage) *x509.Certificate {
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(12 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	return tmpl
}

func writeCertificates(out string, now time.Time) error {
	// The root may sign one intermediate tier; the intermediate signs leaves only.
	root, err := issue(caTemplate("TLS Watch disposable lab root CA", now, 1), nil)
	if err != nil {
		return err
	}
	intermediate, err := issue(caTemplate("TLS Watch disposable lab intermediate CA", now, 0), root)
	if err != nil {
		return err
	}
	server, err := issue(leafTemplate("TLS Watch localhost lab server", now, x509.ExtKeyUsageServerAuth), intermediate)
	if err != nil {
		return err
	}
	client, err := issue(leafTemplate("TLS Watch disposable lab client", now, x509.ExtKeyUsageClientAuth), intermediate)
	if err != nil {
		return err
	}
	serverSVIDTemplate := leafTemplate("TLS Watch SPIFFE server SVID", now, x509.ExtKeyUsageServerAuth)
	serverSVIDTemplate.DNSNames = nil
	serverSVIDTemplate.IPAddresses = nil
	serverSVIDTemplate.URIs, err = spiffeURIs("spiffe://lab.test/ns/tlswatch/sa/server")
	if err != nil {
		return err
	}
	serverSVID, err := issue(serverSVIDTemplate, intermediate)
	if err != nil {
		return err
	}
	clientSVIDTemplate := leafTemplate("TLS Watch SPIFFE client SVID", now, x509.ExtKeyUsageClientAuth)
	clientSVIDTemplate.URIs, err = spiffeURIs("spiffe://lab.test/ns/tlswatch/sa/client")
	if err != nil {
		return err
	}
	clientSVID, err := issue(clientSVIDTemplate, intermediate)
	if err != nil {
		return err
	}

	// The intermediate has pathLen 0, so a CA below it makes the chain invalid.
	subCA, err := issue(caTemplate("TLS Watch pathLen-violating sub-CA", now, 0), intermediate)
	if err != nil {
		return err
	}
	pathLenLeaf, err := issue(leafTemplate("TLS Watch pathLen-violation server", now, x509.ExtKeyUsageServerAuth), subCA)
	if err != nil {
		return err
	}
	constrainedTmpl := caTemplate("TLS Watch lab.test-constrained intermediate CA", now, 0)
	constrainedTmpl.PermittedDNSDomains = []string{"lab.test"}
	constrainedTmpl.PermittedDNSDomainsCritical = true
	constrained, err := issue(constrainedTmpl, root)
	if err != nil {
		return err
	}
	constrainedLeaf, err := issue(leafTemplate("TLS Watch name-constraint-violation server", now, x509.ExtKeyUsageServerAuth), constrained)
	if err != nil {
		return err
	}

	certificates := []struct {
		name  string
		chain []*material
	}{
		{"ca.pem", []*material{root}},
		{"intermediate.pem", []*material{intermediate}},
		{"server.pem", []*material{server}},
		{"server-chain.pem", []*material{server, intermediate}},
		{"client.pem", []*material{client}},
		{"client-chain.pem", []*material{client, intermediate}},
		{"spiffe-server.pem", []*material{serverSVID}},
		{"spiffe-server-chain.pem", []*material{serverSVID, intermediate}},
		{"spiffe-client.pem", []*material{clientSVID}},
		{"spiffe-client-chain.pem", []*material{clientSVID, intermediate}},
		{filepath.Join(fixturesDir, "pathlen-chain.pem"), []*material{pathLenLeaf, subCA, intermediate}},
		{filepath.Join(fixturesDir, "name-constrained-chain.pem"), []*material{constrainedLeaf, constrained}},
	}
	keys := []struct {
		name string
		key  *ecdsa.PrivateKey
	}{
		{"ca-key.pem", root.key},
		{"intermediate-key.pem", intermediate.key},
		{"server-key.pem", server.key},
		{"client-key.pem", client.key},
		{"spiffe-server-key.pem", serverSVID.key},
		{"spiffe-client-key.pem", clientSVID.key},
		{filepath.Join(fixturesDir, "pathlen-key.pem"), pathLenLeaf.key},
		{filepath.Join(fixturesDir, "name-constrained-key.pem"), constrainedLeaf.key},
	}
	if err := os.Mkdir(filepath.Join(out, fixturesDir), 0700); err != nil {
		return fmt.Errorf("create fixtures directory: %w", err)
	}
	for _, cert := range certificates {
		blocks := make([][]byte, 0, len(cert.chain))
		for _, m := range cert.chain {
			blocks = append(blocks, m.der)
		}
		if err := writePEM(filepath.Join(out, cert.name), "CERTIFICATE", 0644, blocks...); err != nil {
			return err
		}
	}
	for _, key := range keys {
		der, err := x509.MarshalPKCS8PrivateKey(key.key)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key.name, err)
		}
		if err := writePEM(filepath.Join(out, key.name), "PRIVATE KEY", 0600, der); err != nil {
			return err
		}
	}
	return nil
}

func writePEM(path, kind string, mode os.FileMode, blocks ...[]byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	var writeErr error
	for _, der := range blocks {
		if writeErr = pem.Encode(file, &pem.Block{Type: kind, Bytes: der}); writeErr != nil {
			break
		}
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
