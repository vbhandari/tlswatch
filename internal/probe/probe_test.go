package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

type lab struct {
	ca  *testpki.CA
	dir string
}

func newLab(t *testing.T) *lab {
	return &lab{ca: testpki.NewCA(t, "probe test CA"), dir: t.TempDir()}
}

// serve starts a TLS server and returns its loopback address.
func (l *lab) serve(t *testing.T, leaf *testpki.Leaf, mutate func(*tls.Config)) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	if mutate != nil {
		mutate(srv.TLS)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func (l *lab) endpoint(t *testing.T, address string) profile.Endpoint {
	return profile.Endpoint{
		Name:       "lab",
		Address:    address,
		ServerName: "localhost",
		Timeout:    profile.NewDuration(5 * time.Second),
		Trust:      profile.Trust{CAFile: testpki.WriteFile(t, l.dir, "ca.pem", l.ca.CertPEM)},
		HTTP:       &profile.HTTP{Path: "/healthz", ExpectStatus: 200},
	}
}

func observe(t *testing.T, e profile.Endpoint) Observation {
	t.Helper()
	target, err := Prepare(e)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	return Run(context.Background(), target, nil)
}

func wantFailure(t *testing.T, obs Observation, stage, kind string) {
	t.Helper()
	if obs.Error == nil {
		t.Fatalf("observation has no error: %+v", obs)
	}
	if obs.Error.Stage != stage || obs.Error.Kind != kind {
		t.Fatalf("failure = %s/%s (%s), want %s/%s", obs.Error.Stage, obs.Error.Kind, obs.Error.Message, stage, kind)
	}
	if obs.TLS != nil && stage != StageHTTP {
		t.Fatalf("failed handshake still recorded TLS state: %+v", obs.TLS)
	}
}

func TestRunObservesVerifiedHandshakeAndHTTP(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Now().Add(6 * time.Hour))
	obs := observe(t, l.endpoint(t, l.serve(t, leaf, nil)))

	if obs.Error != nil {
		t.Fatalf("unexpected error: %+v", obs.Error)
	}
	if obs.TLS.Version != profile.TLS13 || obs.TLS.CipherSuite == "" {
		t.Errorf("tls = %+v", obs.TLS)
	}
	chain := obs.TLS.VerifiedChain
	if len(chain) != 2 || chain[0].Subject != "CN=localhost test server" || chain[1].Subject != "CN=probe test CA" {
		t.Fatalf("verified chain = %+v", chain)
	}
	if !chain[0].NotAfter.Equal(leaf.Cert.NotAfter.UTC()) || len(chain[0].SHA256) != 64 {
		t.Errorf("leaf summary = %+v", chain[0])
	}
	if obs.HTTP == nil || obs.HTTP.Status != 200 {
		t.Errorf("http = %+v", obs.HTTP)
	}
	if obs.Timings == nil || obs.Timings.ConnectMS == nil ||
		obs.Timings.HandshakeMS == nil || obs.Timings.HTTPMS == nil || obs.Timings.DNSMS != nil {
		t.Errorf("timings = %+v, duration = %dms", obs.Timings, obs.DurationMS)
	}
}

func TestHTTPRequestURLHandlesScopedIPv6(t *testing.T) {
	e := profile.Endpoint{
		Address: "[fe80::1%eth0]:443",
		HTTP:    &profile.HTTP{Path: "/healthz"},
	}
	requestURL, host, err := httpRequestURL(e)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := requestURL.String(), "https://[fe80::1%25eth0]/healthz"; got != want {
		t.Fatalf("request URL = %q, want %q", got, want)
	}
	req, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wire.String(), "Host: [fe80::1]\r\n") {
		t.Fatalf("request Host header is not zone-safe: %q", wire.String())
	}
}

func TestRunRecordsALPNAndKeyExchangeGroup(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
		c.NextProtos = []string{"h2"}
	})
	e := l.endpoint(t, addr)
	e.HTTP = nil
	e.ALPN = []string{"http/1.1", "h2"}
	obs := observe(t, e)
	if obs.Error != nil {
		t.Fatalf("observation error = %+v", obs.Error)
	}
	if obs.TLS.ALPN != "h2" || obs.TLS.KeyExchangeGroup == "" ||
		obs.TLS.DidResume == nil || *obs.TLS.DidResume {
		t.Errorf("TLS evidence = %+v", obs.TLS)
	}
}

func TestRunRejectsHTTP1RequestAfterOtherALPN(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
		c.NextProtos = []string{"h2"}
	})
	e := l.endpoint(t, addr)
	e.ALPN = []string{"h2"}
	obs := observe(t, e)
	wantFailure(t, obs, StageHTTP, KindProtocol)
	if obs.TLS == nil || obs.TLS.ALPN != "h2" || obs.Timings.HTTPMS != nil {
		t.Errorf("observation = %+v", obs)
	}
}

func TestRunRecordsSessionResumption(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), nil)
	e := l.endpoint(t, addr)
	e.ResumeSessions = true
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	first := Run(context.Background(), target, nil)
	second := Run(context.Background(), target, nil)
	if first.Error != nil || second.Error != nil {
		t.Fatalf("observations = %+v / %+v", first.Error, second.Error)
	}
	if first.TLS.DidResume == nil || *first.TLS.DidResume ||
		second.TLS.DidResume == nil || !*second.TLS.DidResume {
		t.Fatalf("resumption evidence = first %+v, second %+v", first.TLS, second.TLS)
	}
	if first.TLS.PeerChainBytes == nil || second.TLS.PeerChainBytes != nil || second.TLS.VerifiedChainBytes == nil {
		t.Fatalf("resumption chain-size evidence = first %+v, second %+v", first.TLS, second.TLS)
	}
	if second.TLS.PeerCertificatesCount != 0 || len(second.TLS.VerifiedChain) == 0 {
		t.Fatalf("resumed TLS evidence = %+v", second.TLS)
	}
	if second.TLS.Lifecycle == nil || second.TLS.Lifecycle.Staple.Valid ||
		second.TLS.Lifecycle.Staple.Error == "" {
		t.Fatalf("resumed staple evidence = %+v", second.TLS.Lifecycle)
	}
	for _, cert := range second.TLS.VerifiedChain {
		if cert.SentByPeer != nil {
			t.Errorf("resumed certificate has sent-by-peer evidence: %+v", cert)
		}
	}
}

func TestRunFreshHandshakesByDefault(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), nil)
	target, err := Prepare(l.endpoint(t, addr))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		obs := Run(context.Background(), target, nil)
		if obs.Error != nil || obs.TLS == nil || obs.TLS.DidResume == nil ||
			*obs.TLS.DidResume || obs.TLS.PeerCertificatesCount == 0 {
			t.Fatalf("fresh observation %d = %+v", i, obs)
		}
	}
}

type dialerFunc func(context.Context, string, string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestRunRecordsDurationWhenDialFails(t *testing.T) {
	l := newLab(t)
	target, err := Prepare(l.endpoint(t, "127.0.0.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	dialer := dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		time.Sleep(2 * time.Millisecond)
		return nil, errors.New("connection failed")
	})
	obs := Run(context.Background(), target, dialer)
	if obs.Error == nil || obs.DurationMS < 1 {
		t.Fatalf("failed observation = %+v", obs)
	}
}

func TestRunSeparatesDNSAndConnectTimings(t *testing.T) {
	l := newLab(t)
	e := l.endpoint(t, "timed.example:443")
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	dialer := dialerFunc(func(ctx context.Context, _, address string) (net.Conn, error) {
		if address != "timed.example:443" {
			t.Errorf("dial address = %q", address)
		}
		trace := httptrace.ContextClientTrace(ctx)
		if trace == nil || trace.DNSStart == nil || trace.DNSDone == nil {
			t.Fatal("DNS tracing was not installed")
		}
		trace.DNSStart(httptrace.DNSStartInfo{Host: "timed.example"})
		time.Sleep(2 * time.Millisecond)
		trace.DNSDone(httptrace.DNSDoneInfo{})
		time.Sleep(2 * time.Millisecond)
		return nil, errors.New("connection failed")
	})
	obs := Run(context.Background(), target, dialer)
	if obs.Error == nil || obs.Error.Stage != StageConnect || obs.Timings == nil ||
		obs.Timings.DNSMS == nil || *obs.Timings.DNSMS < 1 ||
		obs.Timings.ConnectMS == nil || *obs.Timings.ConnectMS < 1 ||
		obs.Timings.HandshakeMS != nil {
		t.Fatalf("observation = %+v", obs)
	}

	dnsFailure := dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		trace.DNSStart(httptrace.DNSStartInfo{Host: "timed.example"})
		err := &net.DNSError{Err: "no such host", Name: "timed.example"}
		trace.DNSDone(httptrace.DNSDoneInfo{Err: err})
		return nil, err
	})
	obs = Run(context.Background(), target, dnsFailure)
	if obs.Error == nil || obs.Error.Kind != KindDNS || obs.Timings.DNSMS == nil ||
		obs.Timings.ConnectMS != nil {
		t.Fatalf("DNS failure observation = %+v", obs)
	}
}

func TestRunWithHostnameUsesStandardDialer(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), nil)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	obs := observe(t, l.endpoint(t, net.JoinHostPort("localhost", port)))
	if obs.Error != nil || obs.TLS == nil || obs.HTTP == nil || obs.HTTP.Status != http.StatusOK {
		t.Fatalf("hostname observation = %+v", obs)
	}
	if obs.Timings == nil || obs.Timings.DNSMS == nil || obs.Timings.ConnectMS == nil {
		t.Fatalf("hostname timings = %+v", obs.Timings)
	}
}

type delayedResponseHeaders struct {
	first   bool
	waiting chan struct{}
	release chan struct{}
}

func (r *delayedResponseHeaders) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		return copy(p, "HTTP/1.1 200 OK\r\n"), nil
	}
	if r.waiting != nil {
		close(r.waiting)
		r.waiting = nil
		<-r.release
		return copy(p, "Content-Length: 0\r\n\r\n"), nil
	}
	return 0, io.EOF
}

func TestHTTPTimeStopsAtFirstResponseByte(t *testing.T) {
	waiting := make(chan struct{})
	release := make(chan struct{})
	r := &delayedResponseHeaders{waiting: waiting, release: release}
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	type result struct {
		response *http.Response
		ttfb     time.Duration
		err      error
	}
	started := time.Now()
	results := make(chan result, 1)
	go func() {
		resp, ttfb, err := readHTTPResponse(r, &http.Request{Method: http.MethodGet}, started)
		results <- result{resp, ttfb, err}
	}()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("response parser did not request the remaining headers")
	}
	time.Sleep(30 * time.Millisecond)
	unblock()

	got := <-results
	if got.err != nil {
		t.Fatal(got.err)
	}
	defer got.response.Body.Close()
	if got.response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", got.response.StatusCode)
	}
	if afterFirstByte := time.Since(started) - got.ttfb; afterFirstByte < 20*time.Millisecond {
		t.Fatalf("HTTP timing included delayed headers: first byte %s, remaining %s", got.ttfb, afterFirstByte)
	}
}

func TestRunRecordsNegotiatedTLS12(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	obs := observe(t, l.endpoint(t, addr))
	if obs.Error != nil || obs.TLS.Version != profile.TLS12 {
		t.Fatalf("observation = %+v / %+v", obs.TLS, obs.Error)
	}
}

func TestRunClassifiesVerificationFailures(t *testing.T) {
	l := newLab(t)
	good := l.serve(t, l.ca.Localhost(time.Time{}), nil)
	expired := l.serve(t, l.ca.Issue(testpki.Options{
		CommonName: "expired", DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	}), nil)

	t.Run("unknown authority", func(t *testing.T) {
		e := l.endpoint(t, good)
		e.Trust.CAFile = testpki.WriteFile(t, t.TempDir(), "other.pem", testpki.NewCA(t, "other").CertPEM)
		obs := observe(t, e)
		wantFailure(t, obs, StageHandshake, KindUnknownAuthority)
		if len(obs.Error.UnverifiedCertificates) == 0 || obs.Error.UnverifiedCertificates[0].Subject != "CN=localhost test server" {
			t.Errorf("unverified certificates = %+v", obs.Error.UnverifiedCertificates)
		}
	})
	t.Run("hostname mismatch", func(t *testing.T) {
		e := l.endpoint(t, good)
		e.ServerName = "wrong.example"
		wantFailure(t, observe(t, e), StageHandshake, KindHostnameMismatch)
	})
	t.Run("expired", func(t *testing.T) {
		wantFailure(t, observe(t, l.endpoint(t, expired)), StageHandshake, KindCertificateExpired)
	})
}

func TestRunMutualTLS(t *testing.T) {
	l := newLab(t)
	addr := l.serve(t, l.ca.Localhost(time.Time{}), func(c *tls.Config) {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = l.ca.Pool()
	})

	t.Run("presented client certificate", func(t *testing.T) {
		client := l.ca.Client("probe client")
		e := l.endpoint(t, addr)
		e.ClientCertificate = &profile.ClientCertificate{
			CertFile: testpki.WriteFile(t, l.dir, "client.pem", client.CertPEM),
			KeyFile:  testpki.WriteFile(t, l.dir, "client-key.pem", client.KeyPEM),
		}
		obs := observe(t, e)
		if obs.Error != nil || obs.HTTP.Status != 200 {
			t.Fatalf("observation = %+v / %+v", obs.HTTP, obs.Error)
		}
		if !obs.TLS.ClientCertificateRequested || !obs.TLS.ClientCertificatePresented {
			t.Errorf("client certificate evidence = %+v", obs.TLS)
		}
	})
	t.Run("missing client certificate", func(t *testing.T) {
		// In TLS 1.3 the client's handshake can finish before the server
		// rejects the missing certificate. The alert usually surfaces on the
		// first read, but the server's close can race the request and turn
		// it into a reset, so the request/presentation evidence is what the
		// test relies on.
		obs := observe(t, l.endpoint(t, addr))
		if obs.Error == nil || obs.Error.Stage != StageHTTP || (obs.Error.Kind != KindTLSAlert && obs.Error.Kind != KindNetwork) {
			t.Fatalf("failure = %+v, want http stage tls_alert or network", obs.Error)
		}
		if obs.TLS == nil || obs.HTTP != nil {
			t.Fatalf("tls = %+v, http = %+v", obs.TLS, obs.HTTP)
		}
		if !obs.TLS.ClientCertificateRequested || obs.TLS.ClientCertificatePresented {
			t.Errorf("client certificate evidence = %+v", obs.TLS)
		}
		if obs.Error.Kind == KindTLSAlert && !strings.Contains(obs.Error.Message, "certificate required") {
			t.Errorf("message = %q", obs.Error.Message)
		}
	})
}

func TestRunConnectAndTimeoutFailures(t *testing.T) {
	l := newLab(t)

	t.Run("refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		wantFailure(t, observe(t, l.endpoint(t, addr)), StageConnect, KindNetwork)
	})
	t.Run("silent server times out", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var accepted []net.Conn
		t.Cleanup(func() {
			ln.Close()
			mu.Lock()
			defer mu.Unlock()
			for _, c := range accepted {
				c.Close()
			}
		})
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				accepted = append(accepted, conn)
				mu.Unlock()
			}
		}()
		e := l.endpoint(t, ln.Addr().String())
		e.Timeout = profile.NewDuration(200 * time.Millisecond)
		start := time.Now()
		wantFailure(t, observe(t, e), StageHandshake, KindTimeout)
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Errorf("timeout took %s", elapsed)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		target, err := Prepare(l.endpoint(t, "127.0.0.1:1"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		wantFailure(t, Run(ctx, target, nil), StageConnect, KindCanceled)
	})
}

func TestPrepareRejectsBadMaterial(t *testing.T) {
	l := newLab(t)
	e := l.endpoint(t, "127.0.0.1:1")

	missing := e
	missing.Trust.CAFile = l.dir + "/missing.pem"
	if _, err := Prepare(missing); err == nil || !strings.Contains(err.Error(), "read ca_file") {
		t.Errorf("missing CA error = %v", err)
	}
	notPEM := e
	notPEM.Trust.CAFile = testpki.WriteFile(t, l.dir, "bad.pem", []byte("not a certificate"))
	if _, err := Prepare(notPEM); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Errorf("non-PEM CA error = %v", err)
	}
	badClient := e
	badClient.ClientCertificate = &profile.ClientCertificate{CertFile: e.Trust.CAFile, KeyFile: e.Trust.CAFile}
	if _, err := Prepare(badClient); err == nil || !strings.Contains(err.Error(), "client_certificate") {
		t.Errorf("bad client error = %v", err)
	}
}
