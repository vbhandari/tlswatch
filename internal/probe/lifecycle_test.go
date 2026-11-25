package probe

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/testpki"
	"golang.org/x/crypto/ocsp"
)

func staple(t *testing.T, ca *testpki.CA, leaf *testpki.Leaf, status int, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	data, err := ocsp.CreateResponse(ca.Cert, ca.Cert, ocsp.Response{
		SerialNumber: leaf.Cert.SerialNumber, Status: status,
		ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedAt: thisUpdate,
	}, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStapleEvidence(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	now := time.Now()
	other := l.ca.Localhost(time.Time{})
	valid := staple(t, l.ca, leaf, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))
	tests := []struct {
		name   string
		data   []byte
		valid  bool
		status string
	}{
		{"missing", nil, false, ""},
		{"good", valid, true, "good"},
		{"revoked", staple(t, l.ca, leaf, ocsp.Revoked, now.Add(-time.Hour), now.Add(time.Hour)), true, "revoked"},
		{"unknown", staple(t, l.ca, leaf, ocsp.Unknown, now.Add(-time.Hour), now.Add(time.Hour)), true, "unknown"},
		{"expired", staple(t, l.ca, leaf, ocsp.Good, now.Add(-2*time.Hour), now.Add(-time.Hour)), false, "good"},
		{"future", staple(t, l.ca, leaf, ocsp.Good, now.Add(time.Hour), now.Add(2*time.Hour)), false, "good"},
		{"wrong certificate", staple(t, l.ca, other, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour)), false, ""},
		{"malformed", []byte("not an OCSP response"), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := l.serve(t, leaf, func(c *tls.Config) { c.Certificates[0].OCSPStaple = tt.data })
			obs := observe(t, l.endpoint(t, addr))
			if obs.Error != nil || obs.TLS == nil {
				t.Fatalf("handshake: %+v", obs.Error)
			}
			got := obs.TLS.Lifecycle.Staple
			if got.Presented != (len(tt.data) > 0) || got.Valid != tt.valid || got.Status != tt.status {
				t.Fatalf("staple = %+v", got)
			}
			if len(tt.data) > 0 && !tt.valid && got.Error == "" {
				t.Fatalf("invalid staple has no error: %+v", got)
			}
			if tt.valid && (got.NextUpdate == nil || got.ThisUpdate == nil || got.ProducedAt == nil || got.RemainingSeconds == nil) {
				t.Fatalf("incomplete staple = %+v", got)
			}
		})
	}
}

func sctExtension(t *testing.T, timestamp time.Time) pkix.Extension {
	t.Helper()
	sct := make([]byte, 48)
	binary.BigEndian.PutUint64(sct[33:41], uint64(timestamp.UnixMilli()))
	binary.BigEndian.PutUint16(sct[45:47], 1)
	sct[47] = 1
	list := make([]byte, 4)
	binary.BigEndian.PutUint16(list[0:2], uint16(len(sct)+2))
	binary.BigEndian.PutUint16(list[2:4], uint16(len(sct)))
	list = append(list, sct...)
	value, err := asn1.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSCTList, Value: value}
}

func TestLeafLifecycleMetadata(t *testing.T) {
	l := newLab(t)
	features, err := asn1.Marshal([]int{5})
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UTC().Truncate(time.Millisecond)
	leaf := l.ca.Issue(testpki.Options{
		DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
		OCSPServers:           []string{"http://127.0.0.1:8888/ocsp"},
		CRLDistributionPoints: []string{"http://127.0.0.1:8888/list"},
		ExtraExtensions:       []pkix.Extension{{Id: oidTLSFeature, Value: features}, sctExtension(t, ts)},
	})
	obs := observe(t, l.endpoint(t, l.serve(t, leaf, nil)))
	if obs.Error != nil {
		t.Fatal(obs.Error)
	}
	got := obs.TLS.Lifecycle
	if !got.MustStaple || got.MetadataError != "" || got.SCTError != "" || got.SCTCount != 1 || len(got.SCTTimestamps) != 1 || !got.SCTTimestamps[0].Equal(ts) ||
		len(got.OCSPServers) != 1 || len(got.CRLDistributionPoints) != 1 {
		t.Fatalf("lifecycle = %+v", got)
	}
	if _, err := parseSCTs([]byte{1, 2, 3}); err == nil {
		t.Fatal("malformed SCT list accepted")
	}
	if _, err := parseSCTs(sctExtension(t, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)).Value); err == nil {
		t.Fatal("unrepresentable SCT timestamp accepted")
	}
}

func TestActiveRevocation(t *testing.T) {
	l := newLab(t)
	l.ca = testpki.NewRoot(t, testpki.CAOptions{Name: "CRL issuer", CRLSign: true})
	var ocspResponse, crlResponse []byte
	var requests atomic.Int32
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/ocsp":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
				t.Errorf("OCSP request = %s %s", r.Method, r.Header.Get("Content-Type"))
			}
			data, _ := io.ReadAll(r.Body)
			if _, err := ocsp.ParseRequest(data); err != nil {
				t.Errorf("invalid OCSP request: %v", err)
			}
			w.Write(ocspResponse)
		case "/crl":
			w.Write(crlResponse)
		case "/redirect":
			http.Redirect(w, r, "/ocsp", http.StatusFound)
		}
	}))
	defer responder.Close()
	now := time.Now()
	leaf := l.ca.Issue(testpki.Options{
		DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
		OCSPServers:           []string{responder.URL + "/ocsp"},
		CRLDistributionPoints: []string{responder.URL + "/crl"},
	})
	ocspResponse = staple(t, l.ca, leaf, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))
	var err error
	crlResponse, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.Cert.SerialNumber, RevocationTime: now.Add(-time.Minute)}},
	}, l.ca.Cert, l.ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	addr := l.serve(t, leaf, nil)
	passive := observe(t, l.endpoint(t, addr))
	if passive.Error != nil || passive.TLS.Lifecycle.Active != nil || requests.Load() != 0 {
		t.Fatalf("passive observation = %+v, requests = %d", passive, requests.Load())
	}
	for _, tt := range []struct{ mode, status string }{{"ocsp", "good"}, {"crl", "revoked"}} {
		t.Run(tt.mode, func(t *testing.T) {
			e := l.endpoint(t, addr)
			e.Revocation.Mode = tt.mode
			obs := observe(t, e)
			if obs.Error != nil || obs.TLS.Lifecycle.Active == nil || !obs.TLS.Lifecycle.Active.Valid || obs.TLS.Lifecycle.Active.Status != tt.status {
				t.Fatalf("active evidence = %+v, error = %+v", obs.TLS.Lifecycle.Active, obs.Error)
			}
		})
	}
	for _, rawURL := range []string{"http://localhost:80/x", "http://192.0.2.1/x", responder.URL + "/redirect"} {
		t.Run(rawURL, func(t *testing.T) {
			cert := *leaf.Cert
			cert.OCSPServer = []string{rawURL}
			state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&cert, l.ca.Cert}}}
			got := fetchRevocation(context.Background(), "ocsp", &cert, l.ca.Cert, state)
			if got.Valid || got.Error == "" {
				t.Fatalf("unsafe URL accepted: %+v", got)
			}
		})
	}
}

func TestActiveHTTPSUsesExplicitVerifiedTrust(t *testing.T) {
	l := newLab(t)
	var response []byte
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(response)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{l.ca.Localhost(time.Time{}).TLS}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	leaf := l.ca.Issue(testpki.Options{
		DNSNames: []string{"localhost"}, Usage: x509.ExtKeyUsageServerAuth,
		OCSPServers: []string{server.URL},
	})
	now := time.Now()
	response = staple(t, l.ca, leaf, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))
	e := l.endpoint(t, l.serve(t, leaf, nil))
	e.Revocation.Mode = "ocsp"
	obs := observe(t, e)
	if obs.Error != nil || obs.TLS.Lifecycle.Active == nil || !obs.TLS.Lifecycle.Active.Valid {
		t.Fatalf("HTTPS revocation evidence = %+v, error = %+v", obs.TLS.Lifecycle.Active, obs.Error)
	}
}

func TestInvalidOCSPSignerAndIssuerIdentity(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	otherCA := testpki.NewCA(t, "other")
	now := time.Now()
	data := staple(t, otherCA, leaf, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))
	got := inspectOCSP(data, leaf.Cert, l.ca.Cert, "staple", now)
	if got.Valid || !strings.Contains(got.Error, "signature") {
		t.Fatalf("untrusted signer accepted: %+v", got)
	}
	data, err := ocsp.CreateResponse(otherCA.Cert, l.ca.Cert, ocsp.Response{
		SerialNumber: leaf.Cert.SerialNumber, Status: ocsp.Good,
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
	}, l.ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	got = inspectOCSP(data, leaf.Cert, l.ca.Cert, "staple", now)
	if got.Valid || !strings.Contains(got.Error, "issuer hashes") {
		t.Fatalf("wrong issuer identity accepted: %+v", got)
	}
}

func TestDelegatedOCSPSignerAuthorization(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	now := time.Now()
	for _, tt := range []struct {
		name     string
		usage    x509.ExtKeyUsage
		notAfter time.Time
		valid    bool
	}{
		{"authorized", x509.ExtKeyUsageOCSPSigning, now.Add(time.Hour), true},
		{"wrong usage", x509.ExtKeyUsageServerAuth, now.Add(time.Hour), false},
		{"expired", x509.ExtKeyUsageOCSPSigning, now.Add(-time.Minute), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signer := l.ca.Issue(testpki.Options{CommonName: "responder", Usage: tt.usage, NotBefore: now.Add(-time.Hour), NotAfter: tt.notAfter})
			key, ok := signer.TLS.PrivateKey.(crypto.Signer)
			if !ok {
				t.Fatal("responder key is not a signer")
			}
			data, err := ocsp.CreateResponse(l.ca.Cert, signer.Cert, ocsp.Response{
				SerialNumber: leaf.Cert.SerialNumber, Status: ocsp.Good,
				ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), Certificate: signer.Cert,
			}, key)
			if err != nil {
				t.Fatal(err)
			}
			got := inspectOCSP(data, leaf.Cert, l.ca.Cert, "staple", now)
			if got.Valid != tt.valid || (!tt.valid && got.Error == "") {
				t.Fatalf("delegated evidence = %+v", got)
			}
		})
	}
}

func TestCRLVerificationAndScope(t *testing.T) {
	ca := testpki.NewRoot(t, testpki.CAOptions{Name: "issuer", CRLSign: true})
	other := testpki.NewRoot(t, testpki.CAOptions{Name: "other", CRLSign: true})
	leaf := ca.Localhost(time.Time{})
	now := time.Now()
	for _, tt := range []struct {
		name       string
		signer     *testpki.CA
		next       time.Time
		extensions []pkix.Extension
		valid      bool
	}{
		{"good", ca, now.Add(time.Hour), nil, true},
		{"expired", ca, now.Add(-time.Minute), nil, false},
		{"wrong issuer", other, now.Add(time.Hour), nil, false},
		{"scoped list", ca, now.Add(time.Hour), []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Value: []byte{0x30, 0}}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: tt.next, ExtraExtensions: tt.extensions,
			}, tt.signer.Cert, tt.signer.Key)
			if err != nil {
				t.Fatal(err)
			}
			got := inspectCRL(der, leaf.Cert, ca.Cert, now)
			if got.Valid != tt.valid || (tt.valid && got.Status != "good") || (!tt.valid && got.Error == "") {
				t.Fatalf("CRL evidence = %+v", got)
			}
		})
	}
}

func TestActiveLookupDeadlineAndSize(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-release
			return
		}
		w.Write(make([]byte, maxRevocationResponse+1))
	}))
	defer server.Close()
	state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf.Cert, l.ca.Cert}}}
	cert := *leaf.Cert
	cert.OCSPServer = []string{server.URL + "/slow"}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got := fetchRevocation(ctx, "ocsp", &cert, l.ca.Cert, state)
	close(release)
	if got.Valid || !strings.Contains(got.Error, "deadline") {
		t.Fatalf("deadline evidence = %+v", got)
	}
	cert.OCSPServer = []string{server.URL + "/large"}
	got = fetchRevocation(context.Background(), "ocsp", &cert, l.ca.Cert, state)
	if got.Valid || !strings.Contains(got.Error, "exceeds") {
		t.Fatalf("oversized evidence = %+v", got)
	}
}
