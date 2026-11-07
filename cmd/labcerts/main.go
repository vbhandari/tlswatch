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
	_, err := fmt.Fprintf(stdout, "Created disposable CA and localhost server certificate in %s\nDo not install this CA into OS trust or commit private keys.\n", *out)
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

func writeCertificates(out string, now time.Time) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate server key: %w", err)
	}
	caSerial, err := serialNumber()
	if err != nil {
		return err
	}
	serverSerial, err := serialNumber()
	if err != nil {
		return err
	}
	ca := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "TLS Watch disposable lab CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	server := &x509.Certificate{
		SerialNumber:          serverSerial,
		Subject:               pkix.Name{CommonName: "TLS Watch localhost lab server"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(12 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create CA certificate: %w", err)
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create server certificate: %w", err)
	}
	for _, cert := range []struct {
		name string
		der  []byte
	}{
		{"ca.pem", caDER},
		{"server.pem", serverDER},
	} {
		if err := writePEM(filepath.Join(out, cert.name), "CERTIFICATE", cert.der, 0644); err != nil {
			return err
		}
	}
	for _, key := range []struct {
		name string
		key  *ecdsa.PrivateKey
	}{
		{"ca-key.pem", caKey},
		{"server-key.pem", serverKey},
	} {
		der, err := x509.MarshalPKCS8PrivateKey(key.key)
		if err != nil {
			return fmt.Errorf("encode %s: %w", key.name, err)
		}
		if err := writePEM(filepath.Join(out, key.name), "PRIVATE KEY", der, 0600); err != nil {
			return err
		}
	}
	return nil
}

func writePEM(path, kind string, der []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	writeErr := pem.Encode(file, &pem.Block{Type: kind, Bytes: der})
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
