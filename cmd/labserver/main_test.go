package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/testpki"
)

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type server struct {
	addr   string
	banner string
	stderr *syncBuffer
}

// start runs labserver until the test ends and returns its address.
func start(t *testing.T, args ...string) *server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out, w := io.Pipe()
	stderr := &syncBuffer{}
	done := make(chan error, 1)
	go func() {
		err := run(ctx, append([]string{"-listen", "127.0.0.1:0"}, args...), w, stderr)
		w.CloseWithError(err)
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run after shutdown: %v", err)
		}
	})
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("labserver did not start: %v; stderr=%s", err, stderr)
	}
	go io.Copy(io.Discard, out)
	const prefix = "labserver listening on https://"
	rest, ok := strings.CutPrefix(line, prefix)
	if !ok {
		t.Fatalf("banner = %q", line)
	}
	return &server{addr: strings.Fields(rest)[0], banner: line, stderr: stderr}
}

type pki struct {
	root, intermediate *testpki.CA
	dir                string
}

func newPKI(t *testing.T) *pki {
	root := testpki.NewRoot(t, testpki.CAOptions{Name: "labserver root", MaxPathLen: 1})
	return &pki{root: root, intermediate: root.Intermediate(testpki.CAOptions{Name: "labserver intermediate"}), dir: t.TempDir()}
}

func (p *pki) write(t *testing.T, name string, data []byte) string {
	return testpki.WriteFile(t, p.dir, name, data)
}

func (p *pki) serverFiles(t *testing.T, leaf *testpki.Leaf, chain bool) []string {
	certPEM := leaf.CertPEM
	if chain {
		certPEM = leaf.ChainPEM
	}
	return []string{"-cert", p.write(t, "server.pem", certPEM), "-key", p.write(t, "server-key.pem", leaf.KeyPEM)}
}

func get(addr string, roots *x509.CertPool, mutate func(*tls.Config)) (*http.Response, error) {
	cfg := &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	if mutate != nil {
		mutate(cfg)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	resp, err := client.Get("https://" + addr + "/healthz")
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return resp, nil
}

func TestServesConfiguredChain(t *testing.T) {
	p := newPKI(t)
	leaf := p.intermediate.Localhost(time.Time{})

	t.Run("full chain verifies", func(t *testing.T) {
		s := start(t, p.serverFiles(t, leaf, true)...)
		if !strings.Contains(s.banner, `"CN=localhost test server" with 2 certificate(s)`) ||
			!strings.Contains(s.banner, "client certificate not requested") {
			t.Errorf("banner = %q", s.banner)
		}
		resp, err := get(s.addr, p.root.Pool(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || resp.TLS.NegotiatedProtocol != "http/1.1" ||
			len(resp.TLS.PeerCertificates) != 2 || len(resp.TLS.VerifiedChains[0]) != 3 {
			t.Errorf("status=%d peer=%d", resp.StatusCode, len(resp.TLS.PeerCertificates))
		}
	})
	t.Run("leaf only is rejected", func(t *testing.T) {
		p := newPKI(t)
		leaf := p.intermediate.Localhost(time.Time{})
		s := start(t, p.serverFiles(t, leaf, false)...)
		_, err := get(s.addr, p.root.Pool(), nil)
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("leaf-only error = %v, want unknown authority", err)
		}
	})
}

func TestRequiresClientCertificateWhenConfigured(t *testing.T) {
	p := newPKI(t)
	s := start(t, append(p.serverFiles(t, p.intermediate.Localhost(time.Time{}), true),
		"-client-ca", p.write(t, "client-ca.pem", p.root.RootPEM))...)
	if !strings.Contains(s.banner, "client certificate required") {
		t.Errorf("banner = %q", s.banner)
	}
	if _, err := get(s.addr, p.root.Pool(), nil); err == nil {
		t.Fatal("request without a client certificate succeeded")
	}
	client := p.intermediate.Client("lab client")
	resp, err := get(s.addr, p.root.Pool(), func(c *tls.Config) { c.Certificates = []tls.Certificate{client.TLS} })
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS request = %v, %v", resp, err)
	}
}

func TestTLSVersionBounds(t *testing.T) {
	p := newPKI(t)
	s := start(t, append(p.serverFiles(t, p.intermediate.Localhost(time.Time{}), true), "-max-tls", "1.2")...)
	resp, err := get(s.addr, p.root.Pool(), nil)
	if err != nil || resp.TLS.Version != tls.VersionTLS12 {
		t.Fatalf("negotiated = %v, %v", resp, err)
	}
	if _, err := get(s.addr, p.root.Pool(), func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 }); err == nil {
		t.Fatal("TLS 1.3-only client connected to a TLS 1.2-only server")
	}
}

func TestReloadsChangedCertificateAndKeepsLastGoodPair(t *testing.T) {
	p := newPKI(t)
	first := p.intermediate.Localhost(time.Time{})
	files := p.serverFiles(t, first, true)
	certPath, keyPath := files[1], files[3]
	s := start(t, files...)

	serial := func() string {
		t.Helper()
		resp, err := get(s.addr, p.root.Pool(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp.TLS.PeerCertificates[0].SerialNumber.String()
	}
	touch := func(offset time.Duration) {
		t.Helper()
		at := time.Now().Add(offset)
		for _, path := range []string{certPath, keyPath} {
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := serial(); got != first.Cert.SerialNumber.String() {
		t.Fatalf("initial serial = %s", got)
	}

	second := p.intermediate.Localhost(time.Time{})
	if err := os.WriteFile(certPath, second.ChainPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, second.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	touch(time.Minute)
	if got := serial(); got != second.Cert.SerialNumber.String() {
		t.Fatalf("serial after rotation = %s, want %s", got, second.Cert.SerialNumber)
	}

	// A mismatched key (mid-rotation) must not replace the working pair.
	if err := os.WriteFile(keyPath, first.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	touch(2 * time.Minute)
	if got := serial(); got != second.Cert.SerialNumber.String() {
		t.Fatalf("serial after broken reload = %s", got)
	}
	if log := s.stderr.String(); !strings.Contains(log, "reloaded certificate") || !strings.Contains(log, "keeping current certificate") {
		t.Errorf("stderr = %q", log)
	}
}

func TestRejectsInvalidConfiguration(t *testing.T) {
	p := newPKI(t)
	files := p.serverFiles(t, p.intermediate.Localhost(time.Time{}), true)
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"wildcard listen", append([]string{"-listen", "0.0.0.0:0"}, files...), "loopback"},
		{"hostname listen", append([]string{"-listen", "localhost:0"}, files...), "loopback"},
		{"bad min tls", append([]string{"-min-tls", "1.1"}, files...), "-min-tls"},
		{"inverted bounds", append([]string{"-min-tls", "1.3", "-max-tls", "1.2"}, files...), "greater than"},
		{"missing key", []string{"-cert", files[1], "-key", filepath.Join(p.dir, "missing.pem")}, "missing.pem"},
		{"empty client ca", append([]string{"-client-ca", p.write(t, "empty.pem", []byte("none"))}, files...), "no PEM certificates"},
		{"positional", append(files, "extra"), "positional"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := run(context.Background(), tt.args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run error = %v, want %q", err, tt.want)
			}
		})
	}
}
