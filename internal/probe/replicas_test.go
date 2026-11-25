package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/testpki"
)

type resolverFunc func(context.Context, string) ([]net.IPAddr, error)

func (f resolverFunc) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return f(ctx, host)
}

// serveReplicaPair serves two certificates on one port at two loopback IPs and
// returns the profile address and the IPs a resolver should return. macOS only
// configures 127.0.0.1, so ::1 is used when 127.0.0.2 cannot be bound.
func serveReplicaPair(t *testing.T, first, second *testpki.Leaf) (string, []net.IP) {
	t.Helper()
	primary, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { primary.Close() })
	port := strconv.Itoa(primary.Addr().(*net.TCPAddr).Port)
	var secondary net.Listener
	var secondIP net.IP
	var bindErrors []error
	for _, candidate := range []string{"127.0.0.2", "::1"} {
		listener, err := net.Listen("tcp", net.JoinHostPort(candidate, port))
		if err == nil {
			secondary, secondIP = listener, net.ParseIP(candidate)
			break
		}
		bindErrors = append(bindErrors, err)
	}
	if secondary == nil {
		t.Skipf("no second loopback address is available: %v", errors.Join(bindErrors...))
	}
	t.Cleanup(func() { secondary.Close() })
	for i, listener := range []net.Listener{primary, secondary} {
		leaf := first
		if i == 1 {
			leaf = second
		}
		go func(listener net.Listener, leaf *testpki.Leaf) {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, MinVersion: tls.VersionTLS12})
					if secure.Handshake() == nil {
						io.Copy(io.Discard, secure)
					}
				}(conn)
			}
		}(listener, leaf)
	}
	return "replicas.test:" + port, []net.IP{net.ParseIP("127.0.0.1"), secondIP}
}

func TestRunFansOutAndChecksEveryReplica(t *testing.T) {
	l := newLab(t)
	first, second := l.ca.Localhost(time.Time{}), l.ca.Localhost(time.Time{})
	address, ips := serveReplicaPair(t, first, second)
	e := l.endpoint(t, address)
	e.Resolve = "all"
	e.HTTP = nil
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	resolver := resolverFunc(func(_ context.Context, host string) ([]net.IPAddr, error) {
		calls.Add(1)
		if host != "replicas.test" {
			t.Errorf("resolved host = %q", host)
		}
		return []net.IPAddr{{IP: ips[0]}, {IP: ips[1]}, {IP: ips[0]}}, nil
	})
	obs := RunWithResolver(context.Background(), target, nil, resolver)
	if obs.Error != nil || len(obs.Replicas) != 2 || calls.Load() != 1 || len(obs.ResolvedAddresses) != 2 {
		t.Fatalf("fan-out observation = %+v, resolver calls = %d", obs, calls.Load())
	}
	if obs.ServerName != "localhost" || obs.Address != address || obs.Resolve != "all" {
		t.Fatalf("aggregate identity = %+v", obs)
	}
	for _, replica := range obs.Replicas {
		if replica.TLS == nil || replica.Error != nil || replica.TLS.VerifiedChain[0].DNSNames[0] != "localhost" {
			t.Errorf("replica = %+v", replica)
		}
	}
	if obs.Replicas[0].TLS.VerifiedChain[0].SHA256 == obs.Replicas[1].TLS.VerifiedChain[0].SHA256 {
		t.Fatal("test replicas unexpectedly share a certificate")
	}
}

func TestRunReplicaFanoutRequiresEveryReplicaToPass(t *testing.T) {
	l := newLab(t)
	first := l.ca.Localhost(time.Time{})
	untrusted := testpki.NewCA(t, "untrusted replica CA").Localhost(time.Time{})
	address, ips := serveReplicaPair(t, first, untrusted)
	e := l.endpoint(t, address)
	e.Resolve = "all"
	e.HTTP = nil
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	resolver := resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: ips[0]}, {IP: ips[1]}}, nil
	})
	obs := RunWithResolver(context.Background(), target, nil, resolver)
	if len(obs.Replicas) != 2 || obs.Replicas[0].TLS == nil || obs.Replicas[1].Error == nil {
		t.Fatalf("replica results = %+v", obs.Replicas)
	}
	if obs.Replicas[0].TLS == nil || obs.Replicas[1].TLS != nil {
		t.Fatalf("failed replica was hidden: %+v", obs.Replicas)
	}
}

func TestRunAllResolutionFailuresAndLimits(t *testing.T) {
	l := newLab(t)
	e := l.endpoint(t, "replicas.test:443")
	e.Resolve = "all"
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		lookup func(context.Context, string) ([]net.IPAddr, error)
		want   string
	}{
		{"lookup error", func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("DNS unavailable") }, "DNS unavailable"},
		{"empty answer", func(context.Context, string) ([]net.IPAddr, error) { return nil, nil }, "no IP addresses"},
		{"too many addresses", func(context.Context, string) ([]net.IPAddr, error) {
			addresses := make([]net.IPAddr, MaxResolvedAddresses+1)
			for i := range addresses {
				addresses[i] = net.IPAddr{IP: net.IPv4(byte(i), 0, 0, 1)}
			}
			return addresses, nil
		}, "maximum is"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obs := RunWithResolver(context.Background(), target, nil, resolverFunc(tt.lookup))
			if obs.Error == nil || obs.Error.Kind != KindDNS || !strings.Contains(obs.Error.Message, tt.want) || len(obs.Replicas) != 0 {
				t.Fatalf("resolution observation = %+v", obs)
			}
		})
	}
}
