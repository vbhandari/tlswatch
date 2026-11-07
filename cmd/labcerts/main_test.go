package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func readCertificate(t *testing.T, dir, name string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("invalid certificate PEM: %s", name)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestGenerateCertificates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	out := filepath.Join(t.TempDir(), "generated")
	if err := generate(out, now); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 4 {
		t.Fatalf("expected exactly four files, got %d: %v", len(entries), err)
	}
	ca := readCertificate(t, out, "ca.pem")
	server := readCertificate(t, out, "server.pem")
	if !ca.IsCA || !ca.BasicConstraintsValid || !ca.MaxPathLenZero || ca.MaxPathLen != 0 ||
		ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(ca.ExtKeyUsage) != 0 {
		t.Fatal("unexpected root CA constraints")
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("CA is not self-signed: %v", err)
	}
	if server.IsCA || !server.BasicConstraintsValid || server.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(server.ExtKeyUsage) != 1 || server.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("unexpected server usages or constraints")
	}
	if len(server.DNSNames) != 1 || server.DNSNames[0] != "localhost" || len(server.IPAddresses) != 2 ||
		server.IPAddresses[0].String() != "127.0.0.1" || server.IPAddresses[1].String() != "::1" {
		t.Fatal("unexpected SANs")
	}
	if !ca.NotBefore.Equal(now.Add(-5*time.Minute)) || !server.NotBefore.Equal(ca.NotBefore) ||
		!ca.NotAfter.Equal(now.Add(24*time.Hour)) || !server.NotAfter.Equal(now.Add(12*time.Hour)) {
		t.Fatal("unexpected disposable certificate validity")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		chains, err := server.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: now})
		if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
			t.Fatalf("verify %s: chains=%d, err=%v", host, len(chains), err)
		}
	}
	for _, item := range []struct {
		cert *x509.Certificate
		key  string
	}{
		{ca, "ca-key.pem"},
		{server, "server-key.pem"},
	} {
		if item.cert.SerialNumber.Sign() <= 0 || item.cert.SerialNumber.BitLen() > 128 {
			t.Fatal("serial is not a positive 128-bit-or-smaller number")
		}
		data, err := os.ReadFile(filepath.Join(out, item.key))
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
			t.Fatalf("invalid private key PEM: %s", item.key)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() || !key.PublicKey.Equal(item.cert.PublicKey) {
			t.Fatal("key is not matching ECDSA P-256")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Join(out, item.key))
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatalf("private key is accessible to group/others: %v", err)
			}
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(out)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("output directory is accessible to group/others: %v", err)
		}
	}
}

func TestVerificationFailuresAndFreshMaterial(t *testing.T) {
	now := time.Now()
	parent := t.TempDir()
	first, second := filepath.Join(parent, "first"), filepath.Join(parent, "second")
	for _, out := range []string{first, second} {
		if err := generate(out, now); err != nil {
			t.Fatal(err)
		}
	}
	ca := readCertificate(t, first, "ca.pem")
	server := readCertificate(t, first, "server.pem")
	otherCA := readCertificate(t, second, "ca.pem")
	otherServer := readCertificate(t, second, "server.pem")
	seen := make(map[string]bool)
	for _, cert := range []*x509.Certificate{ca, server, otherCA, otherServer} {
		serial := cert.SerialNumber.String()
		if seen[serial] {
			t.Fatal("serial repeated")
		}
		seen[serial] = true
	}
	if bytes.Equal(ca.RawSubjectPublicKeyInfo, otherCA.RawSubjectPublicKeyInfo) ||
		bytes.Equal(server.RawSubjectPublicKeyInfo, otherServer.RawSubjectPublicKeyInfo) {
		t.Fatal("generated keys repeated")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(otherCA)
	_, err := server.Verify(x509.VerifyOptions{Roots: wrongRoots, DNSName: "localhost", CurrentTime: now})
	var authorityErr x509.UnknownAuthorityError
	if !errors.As(err, &authorityErr) {
		t.Fatalf("expected wrong-root rejection, got %v", err)
	}
	_, err = server.Verify(x509.VerifyOptions{Roots: roots, DNSName: "wrong.example", CurrentTime: now})
	var hostnameErr x509.HostnameError
	if !errors.As(err, &hostnameErr) {
		t.Fatalf("expected hostname rejection, got %v", err)
	}
	for name, opts := range map[string]x509.VerifyOptions{
		"client EKU": {Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		"expired":    {Roots: roots, CurrentTime: now.Add(13 * time.Hour)},
		"not valid":  {Roots: roots, CurrentTime: now.Add(-6 * time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := server.Verify(opts); err == nil {
				t.Fatal("expected verification rejection")
			}
		})
	}
}

func TestOverwriteAndErrors(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "generated")
	if err := generate(out, time.Now()); err != nil {
		t.Fatal(err)
	}
	original := make(map[string][]byte)
	for _, name := range []string{"ca.pem", "server.pem", "ca-key.pem", "server-key.pem"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		original[name] = data
	}
	if err := generate(out, time.Now()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing-directory refusal, got %v", err)
	}
	for name, data := range original {
		after, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || !bytes.Equal(data, after) {
			t.Fatalf("%s changed on refused rerun: %v", name, err)
		}
	}
	empty := filepath.Join(parent, "empty")
	if err := os.Mkdir(empty, 0700); err != nil {
		t.Fatal(err)
	}
	if err := generate(empty, time.Now()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected empty-directory refusal, got %v", err)
	}
	blocker := filepath.Join(parent, "file")
	if err := os.WriteFile(blocker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := generate(blocker, time.Now()); err == nil {
		t.Fatal("accepted a file as output directory")
	}
	if err := generate(filepath.Join(blocker, "child", "generated"), time.Now()); err == nil {
		t.Fatal("accepted a file as parent")
	}
	if err := writePEM(blocker, "CERTIFICATE", []byte("replace"), 0644); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected exclusive-file refusal: %v", err)
	}
	if err := writePEM(filepath.Join(parent, "missing", "cert.pem"), "CERTIFICATE", []byte("data"), 0644); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing-parent write error: %v", err)
	}
	if data, err := os.ReadFile(blocker); err != nil || string(data) != "keep" {
		t.Fatalf("existing file changed: %v", err)
	}
	if err := writeCertificates(empty, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := writeCertificates(empty, time.Now()); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing-certificate refusal: %v", err)
	}
}

func TestRunArguments(t *testing.T) {
	for _, args := range [][]string{{"-out", ""}, {"unexpected"}, {"-unknown"}, {"-out"}} {
		var stdout, stderr bytes.Buffer
		if err := run(args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
			t.Fatalf("args %q: expected error without success output, got %v", args, err)
		}
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-h"}, &stdout, &stderr); err != nil || !strings.Contains(stderr.String(), "-out") {
		t.Fatalf("help: %v, %s", err, stderr.String())
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestRunOutputError(t *testing.T) {
	want := errors.New("output unavailable")
	var stderr bytes.Buffer
	err := run([]string{"-out", filepath.Join(t.TempDir(), "generated")}, failingWriter{want}, &stderr)
	if !errors.Is(err, want) {
		t.Fatalf("expected output error, got %v", err)
	}
}

func TestCLI(t *testing.T) {
	parent := t.TempDir()
	binary := filepath.Join(parent, "labcerts")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	cmd := exec.Command(binary)
	cmd.Dir = parent
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "Created disposable CA") {
		t.Fatalf("default CLI generation: %v\n%s", err, output)
	}
	out := filepath.Join(parent, "lab", "generated")
	ca := readCertificate(t, out, "ca.pem")
	server := readCertificate(t, out, "server.pem")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := server.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost"}); err != nil {
		t.Fatalf("verify CLI output: %v", err)
	}
	cmd = exec.Command(binary)
	cmd.Dir = parent
	output, err = cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 ||
		!strings.Contains(string(output), "existing paths are refused") || strings.Contains(string(output), "Created") {
		t.Fatalf("CLI overwrite rejection: %v\n%s", err, output)
	}
	custom := filepath.Join(parent, "custom output")
	if output, err := exec.Command(binary, "-out", custom).CombinedOutput(); err != nil {
		t.Fatalf("custom CLI output: %v\n%s", err, output)
	}
	readCertificate(t, custom, "server.pem")
	for _, args := range [][]string{{"-out", ""}, {"-unknown"}, {"unexpected"}} {
		output, err := exec.Command(binary, args...).CombinedOutput()
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 ||
			!strings.Contains(string(output), "labcerts:") || strings.Contains(string(output), "Created") {
			t.Fatalf("CLI args %q: %v\n%s", args, err, output)
		}
	}
}
