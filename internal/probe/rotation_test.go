package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/profile"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

func rotationServer(t *testing.T, active *atomic.Pointer[tls.Certificate]) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return active.Load(), nil
		},
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func rotationEndpoint(address, caFile string) profile.Endpoint {
	return profile.Endpoint{
		Name:       "rotation",
		Address:    address,
		ServerName: "localhost",
		Timeout:    profile.NewDuration(5 * time.Second),
		Trust:      profile.Trust{CAFile: caFile},
	}
}

func observeRotation(t *testing.T, endpoint profile.Endpoint) Observation {
	t.Helper()
	target, err := Prepare(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), target, nil)
}

func TestSameCATrustsRenewedLeaf(t *testing.T) {
	ca := testpki.NewCA(t, "rotation CA")
	first := ca.Localhost(time.Now().Add(12 * time.Hour))
	renewed := ca.Localhost(time.Now().Add(24 * time.Hour))
	active := &atomic.Pointer[tls.Certificate]{}
	active.Store(&first.TLS)
	addr := rotationServer(t, active)
	caFile := testpki.WriteFile(t, t.TempDir(), "ca.pem", ca.CertPEM)
	endpoint := rotationEndpoint(addr, caFile)

	before := observeRotation(t, endpoint)
	if before.Error != nil || before.TLS == nil || len(before.TLS.VerifiedChain) < 2 {
		t.Fatalf("initial observation = %+v", before)
	}
	active.Store(&renewed.TLS)
	after := observeRotation(t, endpoint)
	if after.Error != nil || after.TLS == nil || len(after.TLS.VerifiedChain) < 2 {
		t.Fatalf("renewed observation = %+v", after)
	}
	if before.TLS.VerifiedChain[0].SHA256 == after.TLS.VerifiedChain[0].SHA256 {
		t.Fatal("renewal retained the same leaf fingerprint")
	}
	if got, want := after.TLS.VerifiedChain[1].SHA256, before.TLS.VerifiedChain[1].SHA256; got != want {
		t.Errorf("root fingerprint after leaf renewal = %q, want %q", got, want)
	}
}

func TestCARolloverWithOverlappingTrust(t *testing.T) {
	oldCA := testpki.NewCA(t, "old rotation CA")
	newCA := testpki.NewCA(t, "new rotation CA")
	oldLeaf := oldCA.Localhost(time.Now().Add(12 * time.Hour))
	newLeaf := newCA.Localhost(time.Now().Add(24 * time.Hour))
	active := &atomic.Pointer[tls.Certificate]{}
	active.Store(&oldLeaf.TLS)
	addr := rotationServer(t, active)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "roots.pem")
	writeRoots := func(roots []byte) {
		t.Helper()
		if err := os.WriteFile(caFile, roots, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeRoots(oldCA.CertPEM)
	endpoint := rotationEndpoint(addr, caFile)
	obs := observeRotation(t, endpoint)
	if obs.Error != nil || obs.TLS == nil || len(obs.TLS.VerifiedChain) < 2 {
		t.Fatalf("old CA before rollover = %+v", obs)
	}

	overlap := append(append([]byte(nil), oldCA.CertPEM...), newCA.CertPEM...)
	writeRoots(overlap)
	obs = observeRotation(t, endpoint)
	if obs.Error != nil || obs.TLS == nil || len(obs.TLS.VerifiedChain) < 2 ||
		obs.TLS.VerifiedChain[1].Subject != "CN=old rotation CA" {
		t.Fatalf("old CA during overlap = %+v", obs)
	}
	active.Store(&newLeaf.TLS)
	obs = observeRotation(t, endpoint)
	if obs.Error != nil || obs.TLS == nil || len(obs.TLS.VerifiedChain) < 2 ||
		obs.TLS.VerifiedChain[1].Subject != "CN=new rotation CA" {
		t.Fatalf("new CA during overlap = %+v", obs)
	}

	writeRoots(newCA.CertPEM)
	obs = observeRotation(t, endpoint)
	if obs.Error != nil || obs.TLS == nil || len(obs.TLS.VerifiedChain) < 2 ||
		obs.TLS.VerifiedChain[1].Subject != "CN=new rotation CA" {
		t.Fatalf("new CA after pruning old trust = %+v", obs)
	}
	active.Store(&oldLeaf.TLS)
	obs = observeRotation(t, endpoint)
	if obs.Error == nil || obs.Error.Kind != KindUnknownAuthority {
		t.Fatalf("old CA after pruning = %+v, want unknown authority", obs)
	}
}
