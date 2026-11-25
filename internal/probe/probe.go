// Package probe actively connects to an endpoint and records what it observes.
//
// It never decides whether an observation is acceptable; that is the policy
// package's job. Certificate verification is always on: the probe uses only
// the profile's CA file as its root pool and never skips verification.
package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe/starttls"
	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/spiffe"
)

// Stages at which an observation can fail.
const (
	StageConnect   = "connect"
	StageHandshake = "handshake"
	StageIdentity  = "identity"
	StageHTTP      = "http"
)

var errHTTPALPN = errors.New("HTTP/1.1 request cannot use negotiated ALPN protocol")

// Failure kinds. They classify evidence; they are not policy verdicts.
const (
	KindTimeout            = "timeout"
	KindCanceled           = "canceled"
	KindDNS                = "dns"
	KindNetwork            = "network"
	KindUnknownAuthority   = "unknown_authority"
	KindHostnameMismatch   = "hostname_mismatch"
	KindCertificateExpired = "certificate_expired"
	KindCertificateInvalid = "certificate_invalid"
	KindNameConstraint     = "name_constraint_violation"
	KindPathLength         = "path_length_exceeded"
	KindTLSAlert           = "tls_alert"
	KindProtocol           = "protocol"
	KindSPIFFEIdentity     = "spiffe_identity_mismatch"
)

// Observation is the evidence gathered from one endpoint check.
type Observation struct {
	Endpoint          string               `json:"endpoint"`
	Address           string               `json:"address"`
	ServerName        string               `json:"server_name"`
	SPIFFEID          string               `json:"spiffe_id,omitempty"`
	SPIFFETrustDomain string               `json:"spiffe_trust_domain,omitempty"`
	Resolve           string               `json:"resolve,omitempty"`
	StartTLS          string               `json:"starttls,omitempty"`
	StartedAt         time.Time            `json:"started_at"`
	DurationMS        int64                `json:"duration_ms"`
	Timings           *Timings             `json:"timings,omitempty"`
	TLS               *TLSState            `json:"tls,omitempty"`
	HTTP              *HTTPResult          `json:"http,omitempty"`
	Error             *Failure             `json:"error,omitempty"`
	ResolvedAddresses []string             `json:"resolved_addresses,omitempty"`
	Replicas          []ReplicaObservation `json:"replicas,omitempty"`
}

// ReplicaObservation contains the independent result for one resolved IP.
type ReplicaObservation struct {
	Address string      `json:"address"`
	Timings *Timings    `json:"timings,omitempty"`
	TLS     *TLSState   `json:"tls,omitempty"`
	HTTP    *HTTPResult `json:"http,omitempty"`
	Error   *Failure    `json:"error,omitempty"`
}

// Resolver resolves a DNS host to IP addresses for explicit all-address checks.
type Resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

const MaxResolvedAddresses = 32

// Timings records how long each attempted network phase took, in milliseconds.
type Timings struct {
	DNSMS            *int64   `json:"dns_ms,omitempty"`
	ConnectMS        *int64   `json:"connect_ms,omitempty"`
	HandshakeMS      *float64 `json:"handshake_ms,omitempty"`
	HandshakeRXBytes *int64   `json:"handshake_rx_bytes,omitempty"`
	HandshakeTXBytes *int64   `json:"handshake_tx_bytes,omitempty"`
	HTTPMS           *int64   `json:"http_ms,omitempty"`
}

// TLSState is present only when a handshake completed with a verified chain.
type TLSState struct {
	Version            string `json:"version"`
	CipherSuite        string `json:"cipher_suite"`
	ALPN               string `json:"alpn,omitempty"`
	KeyExchangeGroup   string `json:"key_exchange_group,omitempty"`
	KeyExchangeClass   string `json:"key_exchange_class,omitempty"`
	VerifiedChainBytes *int   `json:"verified_chain_bytes,omitempty"`
	PeerChainBytes     *int   `json:"peer_chain_bytes,omitempty"`
	// DidResume is nil for observations recorded before resumption was tracked.
	DidResume *bool `json:"did_resume,omitempty"`
	// PeerCertificatesCount is how many certificates the server sent on the
	// wire; on resumed sessions the verified chain comes from cached evidence.
	PeerCertificatesCount int           `json:"peer_certificates_count"`
	VerifiedChain         []Certificate `json:"verified_chain"`
	Lifecycle             *Lifecycle    `json:"lifecycle,omitempty"`
	// The server asked for a client certificate, and whether one was sent.
	// Together they explain a later mTLS rejection even if its alert is lost.
	ClientCertificateRequested bool            `json:"client_certificate_requested"`
	ClientCertificatePresented bool            `json:"client_certificate_presented"`
	SPIFFEIdentity             *SPIFFEIdentity `json:"spiffe_identity,omitempty"`
}

// SPIFFEIdentity records an identity check performed after normal chain verification.
type SPIFFEIdentity struct {
	Mode       string `json:"mode"`
	Expected   string `json:"expected"`
	MatchedURI string `json:"matched_uri,omitempty"`
	Matched    bool   `json:"matched"`
}

// HTTPResult is present only when the configured request received a response.
type HTTPResult struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// Failure describes where and why an observation stopped.
type Failure struct {
	Stage   string `json:"stage"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
	// UnverifiedCertificates were presented by the peer but failed
	// verification. They are diagnostic evidence, not trusted identities.
	UnverifiedCertificates []Certificate `json:"unverified_certificates,omitempty"`
}

// Certificate is a JSON-friendly certificate summary.
type Certificate struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SerialNumber string    `json:"serial_number"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPAddresses  []string  `json:"ip_addresses,omitempty"`
	URISANs      []string  `json:"uri_sans,omitempty"`
	SHA256       string    `json:"sha256"`
	// SPKISHA256 identifies the key pair: it survives a renewal that reuses
	// the private key and changes when the key is rotated. Anatomy fields are
	// absent from history rows recorded before report schema 3.
	SPKISHA256         string `json:"spki_sha256,omitempty"`
	PublicKeyAlgorithm string `json:"public_key_algorithm,omitempty"`
	PublicKeySize      int    `json:"public_key_size,omitempty"`
	PublicKeyCurve     string `json:"public_key_curve,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	IsCA               bool   `json:"is_ca"`
	// MaxPathLen is the basic-constraints path length; nil when unconstrained.
	MaxPathLen     *int     `json:"max_path_len,omitempty"`
	KeyUsage       []string `json:"key_usage,omitempty"`
	ExtKeyUsage    []string `json:"ext_key_usage,omitempty"`
	SubjectKeyID   string   `json:"subject_key_id,omitempty"`
	AuthorityKeyID string   `json:"authority_key_id,omitempty"`
	// SentByPeer is nil on resumed sessions, where the chain is cached.
	// Otherwise false means the certificate came from local trust.
	SentByPeer *bool `json:"sent_by_peer,omitempty"`
}

// Target is a prepared endpoint whose trust material has been loaded.
type Target struct {
	Endpoint profile.Endpoint
	config   *tls.Config
}

// Prepare loads trust and client material without opening a connection, so
// configuration problems are reported before any endpoint is contacted.
func Prepare(e profile.Endpoint) (*Target, error) {
	cfg := &tls.Config{
		ServerName: e.ServerName,
		MinVersion: tls.VersionTLS12,
		NextProtos: append([]string(nil), e.ALPN...),
	}
	switch e.KeyExchange {
	case "classical":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	case "pq_preferred":
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	}
	if e.ResumeSessions {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(64)
	}
	data, err := os.ReadFile(e.Trust.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("ca_file %s contains no PEM certificates", e.Trust.CAFile)
	}
	cfg.RootCAs = pool
	if c := e.ClientCertificate; c != nil {
		pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load client_certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &Target{Endpoint: e, config: cfg}, nil
}

// Dialer opens the TCP connection; tests may replace it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Run observes the target, resolving every IP only when the profile requests it.
func Run(ctx context.Context, t *Target, dialer Dialer) Observation {
	return RunWithResolver(ctx, t, dialer, nil)
}

// RunWithResolver allows callers and tests to provide an explicit DNS resolver.
func RunWithResolver(ctx context.Context, t *Target, dialer Dialer, resolver Resolver) Observation {
	e := t.Endpoint
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout.Duration)
	defer cancel()
	if e.Resolve != "all" {
		return runOne(ctx, t, dialer, e.Address)
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return runAll(ctx, t, dialer, resolver)
}

func runOne(ctx context.Context, t *Target, dialer Dialer, address string) (obs Observation) {
	e := t.Endpoint
	started := time.Now()
	obs = Observation{
		Endpoint: e.Name, Address: address, ServerName: e.ServerName,
		SPIFFEID: e.SPIFFEID, SPIFFETrustDomain: e.SPIFFETrustDomain,
		Resolve: e.Resolve, StartTLS: e.StartTLS, StartedAt: started.UTC(),
	}
	defer func() { obs.DurationMS = time.Since(started).Milliseconds() }()
	fail := func(stage string, err error) Observation {
		obs.Error = classify(ctx, stage, err)
		return obs
	}

	obs.Timings = &Timings{}
	raw, err := dial(ctx, dialer, address, obs.Timings)
	if err != nil {
		return fail(StageConnect, err)
	}
	defer raw.Close()
	if e.StartTLS != "" {
		if err := starttls.Upgrade(ctx, raw, e.StartTLS); err != nil {
			return fail(StageHandshake, err)
		}
	}
	cfg := t.config.Clone()
	var requested, presented bool
	var spiffeIdentity *SPIFFEIdentity
	var verifiedChains [][]*x509.Certificate
	if e.SPIFFEID != "" || e.SPIFFETrustDomain != "" {
		// URI-only SVIDs have no DNS name to put in tls.Config.ServerName.
		// Keep SPIFFE profiles on explicit certificate verification here,
		// applying the same chain, usage, time, and optional DNS checks.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			var err error
			verifiedChains, err = verifySPIFFEPeer(state, cfg.RootCAs, e.ServerName)
			if err != nil {
				return err
			}
			spiffeIdentity = inspectSPIFFEIdentity(e, verifiedChains[0][0])
			return nil
		}
	}
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		requested = true
		if len(t.config.Certificates) == 0 {
			return &tls.Certificate{}, nil
		}
		presented = true
		return &t.config.Certificates[0], nil
	}
	counted := &handshakeConn{Conn: raw}
	conn := tls.Client(counted, cfg)
	defer conn.Close()
	handshakeStart := time.Now()
	err = conn.HandshakeContext(ctx)
	rx, tx := counted.rx.Load(), counted.tx.Load()
	obs.Timings.HandshakeRXBytes, obs.Timings.HandshakeTXBytes = &rx, &tx
	handshakeMS := float64(time.Since(handshakeStart)) / float64(time.Millisecond)
	obs.Timings.HandshakeMS = &handshakeMS
	if err != nil {
		return fail(StageHandshake, err)
	}
	state := conn.ConnectionState()
	if len(verifiedChains) != 0 {
		state.VerifiedChains = verifiedChains
	}
	obs.TLS = &TLSState{
		ALPN:                       state.NegotiatedProtocol,
		DidResume:                  &state.DidResume,
		Version:                    versionName(state.Version),
		CipherSuite:                tls.CipherSuiteName(state.CipherSuite),
		ClientCertificateRequested: requested,
		ClientCertificatePresented: presented,
		SPIFFEIdentity:             spiffeIdentity,
	}
	if state.CurveID != 0 {
		obs.TLS.KeyExchangeGroup = state.CurveID.String()
		switch state.CurveID {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
			obs.TLS.KeyExchangeClass = "post_quantum_hybrid"
		case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
			obs.TLS.KeyExchangeClass = "classical"
		}
	}
	if !state.DidResume {
		obs.TLS.PeerCertificatesCount = len(state.PeerCertificates)
		bytes := certificateBytes(state.PeerCertificates)
		obs.TLS.PeerChainBytes = &bytes
	}
	if len(state.VerifiedChains) > 0 {
		bytes := certificateBytes(state.VerifiedChains[0])
		obs.TLS.VerifiedChainBytes = &bytes
		obs.TLS.VerifiedChain = summarize(state.VerifiedChains[0])
		obs.TLS.Lifecycle = observeLifecycle(ctx, state, e.Revocation.Mode)
		if !state.DidResume {
			sent := make(map[string]bool, len(state.PeerCertificates))
			for _, c := range state.PeerCertificates {
				sent[string(c.Raw)] = true
			}
			for i, c := range state.VerifiedChains[0] {
				wasSent := sent[string(c.Raw)]
				obs.TLS.VerifiedChain[i].SentByPeer = &wasSent
			}
		}
	}
	if spiffeIdentity != nil && !spiffeIdentity.Matched {
		obs.Error = &Failure{
			Stage: StageIdentity, Kind: KindSPIFFEIdentity,
			Message: fmt.Sprintf("verified certificate has no URI SAN matching %s", spiffeIdentity.Expected),
		}
		return obs
	}

	if e.HTTP == nil {
		return obs
	}
	if state.NegotiatedProtocol != "" && state.NegotiatedProtocol != "http/1.1" {
		return fail(StageHTTP, fmt.Errorf("%w %q", errHTTPALPN, state.NegotiatedProtocol))
	}
	status, httpDuration, err := get(ctx, conn, e)
	obs.Timings.HTTPMS = elapsedMS(httpDuration)
	if err != nil {
		return fail(StageHTTP, err)
	}
	obs.HTTP = &HTTPResult{Path: e.HTTP.Path, Status: status}
	return obs
}

type handshakeConn struct {
	net.Conn
	rx, tx atomic.Int64
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.rx.Add(int64(n))
	return n, err
}

func (c *handshakeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.tx.Add(int64(n))
	return n, err
}

func certificateBytes(certs []*x509.Certificate) int {
	total := 0
	for _, cert := range certs {
		total += len(cert.Raw)
	}
	return total
}

func runAll(ctx context.Context, t *Target, dialer Dialer, resolver Resolver) (obs Observation) {
	e := t.Endpoint
	started := time.Now()
	obs = Observation{
		Endpoint: e.Name, Address: e.Address, ServerName: e.ServerName,
		SPIFFEID: e.SPIFFEID, SPIFFETrustDomain: e.SPIFFETrustDomain, Resolve: e.Resolve,
		StartTLS: e.StartTLS, StartedAt: started.UTC(), Timings: &Timings{},
	}
	defer func() { obs.DurationMS = time.Since(started).Milliseconds() }()
	fail := func(err error) Observation {
		obs.Error = classify(ctx, StageConnect, err)
		if ctx.Err() == nil && obs.Error.Kind == KindNetwork {
			obs.Error.Kind = KindDNS
		}
		return obs
	}
	host, port, err := net.SplitHostPort(e.Address)
	if err != nil {
		return fail(fmt.Errorf("split resolve address: %w", err))
	}
	resolveStart := time.Now()
	addresses, err := resolver.LookupIPAddr(ctx, host)
	obs.Timings.DNSMS = elapsedMS(time.Since(resolveStart))
	if err != nil {
		return fail(fmt.Errorf("resolve %q: %w", host, err))
	}
	unique := make(map[string]bool)
	for _, entry := range addresses {
		ip := entry.IP
		if ip == nil {
			continue
		}
		if ipv4 := ip.To4(); ipv4 != nil {
			ip = ipv4
		}
		ipHost := ip.String()
		if entry.Zone != "" {
			ipHost += "%" + entry.Zone
		}
		address := net.JoinHostPort(ipHost, port)
		unique[address] = true
	}
	if len(unique) == 0 {
		return fail(fmt.Errorf("resolve %q returned no IP addresses", host))
	}
	if len(unique) > MaxResolvedAddresses {
		return fail(fmt.Errorf("resolve %q returned %d addresses; maximum is %d", host, len(unique), MaxResolvedAddresses))
	}
	obs.ResolvedAddresses = make([]string, 0, len(unique))
	for address := range unique {
		obs.ResolvedAddresses = append(obs.ResolvedAddresses, address)
	}
	sort.Strings(obs.ResolvedAddresses)
	obs.Replicas = make([]ReplicaObservation, 0, len(obs.ResolvedAddresses))
	target := *t
	target.Endpoint.Resolve = ""
	target.config = t.config.Clone()
	target.config.ClientSessionCache = nil
	for _, address := range obs.ResolvedAddresses {
		replica := runOne(ctx, &target, dialer, address)
		obs.Replicas = append(obs.Replicas, ReplicaObservation{
			Address: address, Timings: replica.Timings, TLS: replica.TLS, HTTP: replica.HTTP, Error: replica.Error,
		})
	}
	return obs
}

func dial(ctx context.Context, dialer Dialer, address string, timings *Timings) (net.Conn, error) {
	var mu sync.Mutex
	var dnsStart time.Time
	var dnsDuration time.Duration
	var dnsStarted, dnsDone bool
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			mu.Lock()
			defer mu.Unlock()
			dnsStart = time.Now()
			dnsStarted = true
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			mu.Lock()
			defer mu.Unlock()
			if dnsStarted {
				dnsDuration = time.Since(dnsStart)
				dnsDone = true
			}
		},
	}
	ctx = httptrace.WithClientTrace(ctx, trace)
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	total := time.Since(started)

	mu.Lock()
	observedDNS, completedDNS := dnsStarted, dnsDone
	if observedDNS && !completedDNS {
		dnsDuration = time.Since(dnsStart)
	}
	dns := dnsDuration
	mu.Unlock()
	if dns > total {
		dns = total
	}
	if observedDNS {
		timings.DNSMS = elapsedMS(dns)
	}
	var dnsErr *net.DNSError
	if !(observedDNS && (errors.As(err, &dnsErr) || !completedDNS)) {
		timings.ConnectMS = elapsedMS(total - dns)
	}
	if err == nil && conn == nil {
		return nil, errors.New("dialer returned a nil connection")
	}
	return conn, err
}

func elapsedMS(d time.Duration) *int64 {
	ms := int64(0)
	if d > 0 {
		ms = int64((d + time.Millisecond - 1) / time.Millisecond)
	}
	return &ms
}

// get sends one HTTP/1.1 request over the already-verified TLS connection, so
// the HTTP result is tied to the exact handshake that was observed.
func get(ctx context.Context, conn *tls.Conn, e profile.Endpoint) (int, time.Duration, error) {
	started := time.Now()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return 0, time.Since(started), err
		}
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	requestURL, host, err := httpRequestURL(e)
	if err != nil {
		return 0, time.Since(started), err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return 0, time.Since(started), err
	}
	req.Host = host
	req.Close = true
	req.Header.Set("User-Agent", "tlswatch")
	if err := req.Write(conn); err != nil {
		return 0, time.Since(started), err
	}
	resp, ttfb, err := readHTTPResponse(conn, req, started)
	if err != nil {
		return 0, ttfb, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, ttfb, nil
}

func httpRequestURL(e profile.Endpoint) (*url.URL, string, error) {
	addressHost, port, err := net.SplitHostPort(e.Address)
	if err != nil {
		return nil, "", fmt.Errorf("split HTTP endpoint address: %w", err)
	}
	host := e.ServerName
	if host == "" {
		host = addressHost
	}
	authority := host
	if port != "443" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	path, err := url.ParseRequestURI(e.HTTP.Path)
	if err != nil {
		return nil, "", fmt.Errorf("parse HTTP request path: %w", err)
	}
	requestURL := &url.URL{
		Scheme: "https", Host: authority,
		Path: path.Path, RawPath: path.RawPath, RawQuery: path.RawQuery,
	}
	headerHost := host
	if zone := strings.LastIndex(headerHost, "%"); zone >= 0 && strings.Contains(headerHost, ":") {
		headerHost = headerHost[:zone]
	}
	hostHeader := headerHost
	if port != "443" {
		hostHeader = net.JoinHostPort(headerHost, port)
	} else if strings.Contains(headerHost, ":") {
		hostHeader = "[" + headerHost + "]"
	}
	return requestURL, hostHeader, nil
}

func readHTTPResponse(r io.Reader, req *http.Request, started time.Time) (*http.Response, time.Duration, error) {
	buffered := bufio.NewReader(r)
	_, err := buffered.Peek(1)
	ttfb := time.Since(started)
	if err != nil {
		return nil, ttfb, err
	}
	resp, err := http.ReadResponse(buffered, req)
	return resp, ttfb, err
}

func classify(ctx context.Context, stage string, err error) *Failure {
	f := &Failure{Stage: stage, Kind: KindNetwork, Message: err.Error()}
	var (
		verr     *tls.CertificateVerificationError
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		dnsErr   *net.DNSError
		opErr    *net.OpError
		recErr   tls.RecordHeaderError
	)
	if errors.As(err, &verr) {
		f.UnverifiedCertificates = summarize(verr.UnverifiedCertificates)
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		f.Kind = KindTimeout
	case errors.Is(ctx.Err(), context.Canceled):
		f.Kind = KindCanceled
	case errors.As(err, &unknown):
		f.Kind = KindUnknownAuthority
	case errors.As(err, &hostname):
		f.Kind = KindHostnameMismatch
	case errors.As(err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			f.Kind = KindCertificateExpired
		case x509.CANotAuthorizedForThisName:
			f.Kind = KindNameConstraint
		case x509.TooManyIntermediates:
			f.Kind = KindPathLength
		default:
			f.Kind = KindCertificateInvalid
		}
	case verr != nil:
		f.Kind = KindCertificateInvalid
	case errors.As(err, &dnsErr):
		f.Kind = KindDNS
	case errors.As(err, &opErr) && opErr.Op == "remote error":
		// The peer sent a TLS alert, for example rejecting a missing client
		// certificate. In TLS 1.3 that can arrive after the client handshake.
		f.Kind = KindTLSAlert
	case errors.As(err, &recErr):
		f.Kind = KindProtocol
	case errors.Is(err, errHTTPALPN):
		f.Kind = KindProtocol
	case stage == StageHandshake:
		f.Kind = KindProtocol
	}
	return f
}

func verifySPIFFEPeer(state tls.ConnectionState, roots *x509.CertPool, serverName string) ([][]*x509.Certificate, error) {
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("SPIFFE identity check requires a peer certificate")
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range state.PeerCertificates[1:] {
		intermediates.AddCert(certificate)
	}
	chains, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: serverName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, &tls.CertificateVerificationError{
			UnverifiedCertificates: state.PeerCertificates,
			Err:                    fmt.Errorf("verify server certificate chain: %w", err),
		}
	}
	return chains, nil
}

func summarize(certs []*x509.Certificate) []Certificate {
	out := make([]Certificate, 0, len(certs))
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		ips := make([]string, 0, len(c.IPAddresses))
		for _, ip := range c.IPAddresses {
			ips = append(ips, ip.String())
		}
		size, curve := publicKeyShape(c.PublicKey)
		var maxPathLen *int
		if c.BasicConstraintsValid && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
			n := c.MaxPathLen
			maxPathLen = &n
		}
		out = append(out, Certificate{
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			SerialNumber:       c.SerialNumber.Text(16),
			NotBefore:          c.NotBefore.UTC(),
			NotAfter:           c.NotAfter.UTC(),
			DNSNames:           c.DNSNames,
			IPAddresses:        ips,
			URISANs:            uriSANStrings(c.URIs),
			SHA256:             hex.EncodeToString(sum[:]),
			SPKISHA256:         hex.EncodeToString(spki[:]),
			PublicKeyAlgorithm: c.PublicKeyAlgorithm.String(),
			PublicKeySize:      size,
			PublicKeyCurve:     curve,
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			IsCA:               c.IsCA,
			MaxPathLen:         maxPathLen,
			KeyUsage:           keyUsageNames(c.KeyUsage),
			ExtKeyUsage:        extKeyUsageNames(c),
			SubjectKeyID:       hex.EncodeToString(c.SubjectKeyId),
			AuthorityKeyID:     hex.EncodeToString(c.AuthorityKeyId),
		})
	}
	return out
}

func uriSANStrings(uris []*url.URL) []string {
	out := make([]string, 0, len(uris))
	for _, uri := range uris {
		out = append(out, uri.String())
	}
	return out
}

func inspectSPIFFEIdentity(e profile.Endpoint, certificate *x509.Certificate) *SPIFFEIdentity {
	mode, expected := "spiffe_id", e.SPIFFEID
	if expected == "" {
		mode, expected = "spiffe_trust_domain", e.SPIFFETrustDomain
	}
	matchedURI, matched := spiffe.Match(uriSANStrings(certificate.URIs), e.SPIFFEID, e.SPIFFETrustDomain)
	return &SPIFFEIdentity{Mode: mode, Expected: expected, MatchedURI: matchedURI, Matched: matched}
}

// publicKeyShape reports the key strength in bits and, for ECDSA, the curve.
func publicKeyShape(key any) (int, string) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize, k.Curve.Params().Name
	case ed25519.PublicKey:
		return 256, ""
	}
	return 0, ""
}

var keyUsages = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "digital_signature"},
	{x509.KeyUsageContentCommitment, "content_commitment"},
	{x509.KeyUsageKeyEncipherment, "key_encipherment"},
	{x509.KeyUsageDataEncipherment, "data_encipherment"},
	{x509.KeyUsageKeyAgreement, "key_agreement"},
	{x509.KeyUsageCertSign, "cert_sign"},
	{x509.KeyUsageCRLSign, "crl_sign"},
	{x509.KeyUsageEncipherOnly, "encipher_only"},
	{x509.KeyUsageDecipherOnly, "decipher_only"},
}

func keyUsageNames(usage x509.KeyUsage) []string {
	var names []string
	for _, u := range keyUsages {
		if usage&u.bit != 0 {
			names = append(names, u.name)
		}
	}
	return names
}

var extKeyUsages = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:             "any",
	x509.ExtKeyUsageServerAuth:      "server_auth",
	x509.ExtKeyUsageClientAuth:      "client_auth",
	x509.ExtKeyUsageCodeSigning:     "code_signing",
	x509.ExtKeyUsageEmailProtection: "email_protection",
	x509.ExtKeyUsageTimeStamping:    "time_stamping",
	x509.ExtKeyUsageOCSPSigning:     "ocsp_signing",
}

// extKeyUsageNames keeps certificate order; unrecognized usages appear as OIDs.
func extKeyUsageNames(c *x509.Certificate) []string {
	var names []string
	for _, u := range c.ExtKeyUsage {
		name, ok := extKeyUsages[u]
		if !ok {
			name = fmt.Sprintf("ext_key_usage_%d", u)
		}
		names = append(names, name)
	}
	for _, oid := range c.UnknownExtKeyUsage {
		names = append(names, oid.String())
	}
	return names
}

// versionName converts a TLS version constant to the profile notation.
func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return profile.TLS12
	case tls.VersionTLS13:
		return profile.TLS13
	}
	return fmt.Sprintf("0x%04x", v)
}
