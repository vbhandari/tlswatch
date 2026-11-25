package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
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

func readChain(t *testing.T, dir, name string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var chain []*x509.Certificate
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("invalid certificate PEM bundle: %s", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, cert)
	}
	return chain
}

func pools(root, intermediate *x509.Certificate) (*x509.CertPool, *x509.CertPool) {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	intermediates.AddCert(intermediate)
	return roots, intermediates
}

func TestGenerateCertificates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	out := filepath.Join(t.TempDir(), "generated")
	if err := generate(out, now); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 17 {
		t.Fatalf("expected sixteen files and a fixtures directory, got %d: %v", len(entries), err)
	}
	fixtures, err := os.ReadDir(filepath.Join(out, "fixtures"))
	if err != nil || len(fixtures) != 4 {
		t.Fatalf("expected four fixture files, got %d: %v", len(fixtures), err)
	}
	ca := readCertificate(t, out, "ca.pem")
	intermediate := readCertificate(t, out, "intermediate.pem")
	server := readCertificate(t, out, "server.pem")
	client := readCertificate(t, out, "client.pem")
	serverSVID := readCertificate(t, out, "spiffe-server.pem")
	clientSVID := readCertificate(t, out, "spiffe-client.pem")
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.MaxPathLenZero || ca.MaxPathLen != 1 ||
		ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || len(ca.ExtKeyUsage) != 0 {
		t.Fatal("unexpected root CA constraints")
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("CA is not self-signed: %v", err)
	}
	if !intermediate.IsCA || !intermediate.MaxPathLenZero || intermediate.MaxPathLen != 0 ||
		intermediate.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Fatal("unexpected intermediate CA constraints")
	}
	if err := intermediate.CheckSignatureFrom(ca); err != nil ||
		!bytes.Equal(intermediate.AuthorityKeyId, ca.SubjectKeyId) {
		t.Fatalf("intermediate is not issued by the root: %v", err)
	}
	for _, leaf := range []*x509.Certificate{server, client, serverSVID, clientSVID} {
		if err := leaf.CheckSignatureFrom(intermediate); err != nil ||
			!bytes.Equal(leaf.AuthorityKeyId, intermediate.SubjectKeyId) {
			t.Fatalf("%s is not issued by the intermediate: %v", leaf.Subject, err)
		}
	}
	if server.IsCA || !server.BasicConstraintsValid || server.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(server.ExtKeyUsage) != 1 || server.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("unexpected server usages or constraints")
	}
	if client.IsCA || !client.BasicConstraintsValid || client.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(client.ExtKeyUsage) != 1 || client.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("unexpected client usages or constraints")
	}
	if len(serverSVID.URIs) != 1 || serverSVID.URIs[0].String() != "spiffe://lab.test/ns/tlswatch/sa/server" ||
		len(serverSVID.ExtKeyUsage) != 1 || serverSVID.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(serverSVID.DNSNames) != 0 || len(serverSVID.IPAddresses) != 0 ||
		len(clientSVID.URIs) != 1 || clientSVID.URIs[0].String() != "spiffe://lab.test/ns/tlswatch/sa/client" ||
		len(clientSVID.ExtKeyUsage) != 1 || clientSVID.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("unexpected SPIFFE SVID URI SANs or usages")
	}
	if len(server.DNSNames) != 1 || server.DNSNames[0] != "localhost" || len(server.IPAddresses) != 2 ||
		server.IPAddresses[0].String() != "127.0.0.1" || server.IPAddresses[1].String() != "::1" {
		t.Fatal("unexpected SANs")
	}
	if !ca.NotBefore.Equal(now.Add(-5*time.Minute)) || !server.NotBefore.Equal(ca.NotBefore) ||
		!client.NotBefore.Equal(ca.NotBefore) || !intermediate.NotBefore.Equal(ca.NotBefore) ||
		!ca.NotAfter.Equal(now.Add(24*time.Hour)) || !intermediate.NotAfter.Equal(ca.NotAfter) ||
		!server.NotAfter.Equal(now.Add(12*time.Hour)) || !client.NotAfter.Equal(now.Add(12*time.Hour)) ||
		!serverSVID.NotAfter.Equal(now.Add(12*time.Hour)) || !clientSVID.NotAfter.Equal(now.Add(12*time.Hour)) {
		t.Fatal("unexpected disposable certificate validity")
	}
	for name, leaf := range map[string]*x509.Certificate{
		"server-chain.pem": server, "client-chain.pem": client,
		"spiffe-server-chain.pem": serverSVID, "spiffe-client-chain.pem": clientSVID,
	} {
		chain := readChain(t, out, name)
		if len(chain) != 2 || !chain[0].Equal(leaf) || !chain[1].Equal(intermediate) {
			t.Fatalf("%s is not leaf followed by intermediate", name)
		}
	}

	roots, intermediates := pools(ca, intermediate)
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		chains, err := server.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, DNSName: host, CurrentTime: now,
		})
		if err != nil || len(chains) != 1 || len(chains[0]) != 3 {
			t.Fatalf("verify %s: chains=%d, err=%v", host, len(chains), err)
		}
	}
	var authorityErr x509.UnknownAuthorityError
	if _, err := server.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost", CurrentTime: now}); !errors.As(err, &authorityErr) {
		t.Fatalf("server without its intermediate: expected unknown authority, got %v", err)
	}
	clientChains, err := client.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil || len(clientChains) != 1 || len(clientChains[0]) != 3 {
		t.Fatalf("verify client certificate: chains=%d, err=%v", len(clientChains), err)
	}
	if _, err := client.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("client certificate unexpectedly verifies for server authentication")
	}
	for _, svid := range []struct {
		cert  *x509.Certificate
		usage x509.ExtKeyUsage
	}{
		{serverSVID, x509.ExtKeyUsageServerAuth},
		{clientSVID, x509.ExtKeyUsageClientAuth},
	} {
		chains, err := svid.cert.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{svid.usage},
		})
		if err != nil || len(chains) != 1 || len(chains[0]) != 3 {
			t.Fatalf("verify SPIFFE SVID %s: chains=%d, err=%v", svid.cert.Subject, len(chains), err)
		}
	}

	for _, fixture := range []struct {
		chain, key string
		reason     x509.InvalidReason
	}{
		{"pathlen-chain.pem", "pathlen-key.pem", x509.TooManyIntermediates},
		{"name-constrained-chain.pem", "name-constrained-key.pem", x509.CANotAuthorizedForThisName},
	} {
		chain := readChain(t, filepath.Join(out, "fixtures"), fixture.chain)
		pool := x509.NewCertPool()
		for _, c := range chain[1:] {
			pool.AddCert(c)
		}
		_, err := chain[0].Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: pool, DNSName: "localhost", CurrentTime: now,
		})
		var invalid x509.CertificateInvalidError
		if !errors.As(err, &invalid) || invalid.Reason != fixture.reason {
			t.Fatalf("%s: expected invalid reason %d, got %v", fixture.chain, fixture.reason, err)
		}
		if _, err := tls.LoadX509KeyPair(
			filepath.Join(out, "fixtures", fixture.chain), filepath.Join(out, "fixtures", fixture.key),
		); err != nil {
			t.Fatalf("%s does not match %s: %v", fixture.chain, fixture.key, err)
		}
	}

	for _, item := range []struct {
		cert *x509.Certificate
		key  string
	}{
		{ca, "ca-key.pem"},
		{intermediate, "intermediate-key.pem"},
		{server, "server-key.pem"},
		{client, "client-key.pem"},
		{serverSVID, "spiffe-server-key.pem"},
		{clientSVID, "spiffe-client-key.pem"},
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
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{out, filepath.Join(out, "fixtures")} {
			info, err := os.Stat(dir)
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatalf("%s is accessible to group/others: %v", dir, err)
			}
		}
		for _, key := range []string{
			"ca-key.pem", "intermediate-key.pem", "server-key.pem", "client-key.pem",
			"spiffe-server-key.pem", "spiffe-client-key.pem",
			filepath.Join("fixtures", "pathlen-key.pem"), filepath.Join("fixtures", "name-constrained-key.pem"),
		} {
			info, err := os.Stat(filepath.Join(out, key))
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatalf("%s is accessible to group/others: %v", key, err)
			}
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
	intermediate := readCertificate(t, first, "intermediate.pem")
	server := readCertificate(t, first, "server.pem")
	client := readCertificate(t, first, "client.pem")
	otherCA := readCertificate(t, second, "ca.pem")
	otherIntermediate := readCertificate(t, second, "intermediate.pem")
	otherServer := readCertificate(t, second, "server.pem")
	otherClient := readCertificate(t, second, "client.pem")
	seen := make(map[string]bool)
	for _, cert := range []*x509.Certificate{ca, intermediate, server, client, otherCA, otherIntermediate, otherServer, otherClient} {
		serial := cert.SerialNumber.String()
		if seen[serial] {
			t.Fatal("serial repeated")
		}
		seen[serial] = true
	}
	if bytes.Equal(ca.RawSubjectPublicKeyInfo, otherCA.RawSubjectPublicKeyInfo) ||
		bytes.Equal(intermediate.RawSubjectPublicKeyInfo, otherIntermediate.RawSubjectPublicKeyInfo) ||
		bytes.Equal(server.RawSubjectPublicKeyInfo, otherServer.RawSubjectPublicKeyInfo) ||
		bytes.Equal(client.RawSubjectPublicKeyInfo, otherClient.RawSubjectPublicKeyInfo) {
		t.Fatal("generated keys repeated")
	}
	roots, intermediates := pools(ca, intermediate)
	wrongRoots := x509.NewCertPool()
	wrongRoots.AddCert(otherCA)
	_, err := server.Verify(x509.VerifyOptions{Roots: wrongRoots, Intermediates: intermediates, DNSName: "localhost", CurrentTime: now})
	var authorityErr x509.UnknownAuthorityError
	if !errors.As(err, &authorityErr) {
		t.Fatalf("expected wrong-root rejection, got %v", err)
	}
	_, err = server.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "wrong.example", CurrentTime: now})
	var hostnameErr x509.HostnameError
	if !errors.As(err, &hostnameErr) {
		t.Fatalf("expected hostname rejection, got %v", err)
	}
	for name, opts := range map[string]x509.VerifyOptions{
		"client EKU": {Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		"expired":    {Roots: roots, Intermediates: intermediates, CurrentTime: now.Add(13 * time.Hour)},
		"not valid":  {Roots: roots, Intermediates: intermediates, CurrentTime: now.Add(-6 * time.Minute)},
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
	for _, name := range []string{
		"ca.pem", "ca-key.pem", "intermediate.pem", "intermediate-key.pem", "server.pem", "server-chain.pem",
		"server-key.pem", "client.pem", "client-chain.pem", "client-key.pem",
		filepath.Join("fixtures", "pathlen-chain.pem"), filepath.Join("fixtures", "name-constrained-key.pem"),
	} {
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
	if err := writePEM(blocker, "CERTIFICATE", 0644, []byte("replace")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected exclusive-file refusal: %v", err)
	}
	if err := writePEM(filepath.Join(parent, "missing", "cert.pem"), "CERTIFICATE", 0644, []byte("data")); !errors.Is(err, os.ErrNotExist) {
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
	if err != nil || !strings.Contains(string(output), "Created disposable root CA, intermediate CA, localhost server, client") {
		t.Fatalf("default CLI generation: %v\n%s", err, output)
	}
	out := filepath.Join(parent, "lab", "generated")
	roots, intermediates := pools(readCertificate(t, out, "ca.pem"), readCertificate(t, out, "intermediate.pem"))
	server := readChain(t, out, "server-chain.pem")[0]
	if _, err := server.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "localhost"}); err != nil {
		t.Fatalf("verify CLI output: %v", err)
	}
	client := readCertificate(t, out, "client.pem")
	if _, err := client.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify CLI client output: %v", err)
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
	readCertificate(t, custom, "client.pem")
	for _, args := range [][]string{{"-out", ""}, {"-unknown"}, {"unexpected"}} {
		output, err := exec.Command(binary, args...).CombinedOutput()
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 ||
			!strings.Contains(string(output), "labcerts:") || strings.Contains(string(output), "Created") {
			t.Fatalf("CLI args %q: %v\n%s", args, err, output)
		}
	}
}
