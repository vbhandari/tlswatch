package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/probe/starttls"
	"github.com/vbhandari/tlswatch/internal/testpki"
)

func serveStartTLS(t *testing.T, protocol string, leaf *testpki.Leaf, reject bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				switch protocol {
				case starttls.Postgres:
					request := make([]byte, 8)
					if _, err := io.ReadFull(reader, request); err != nil {
						return
					}
					if reject {
						conn.Write([]byte{'N'})
						return
					}
					if _, err := conn.Write([]byte{'S'}); err != nil {
						return
					}
				case starttls.SMTP:
					fmt.Fprint(conn, "220 mx.example ESMTP\r\n")
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
					fmt.Fprint(conn, "250 mx.example\r\n")
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
					if reject {
						fmt.Fprint(conn, "454 TLS not available\r\n")
						return
					}
					fmt.Fprint(conn, "220 ready for TLS\r\n")
				case starttls.IMAP:
					fmt.Fprint(conn, "* OK imap.example ready\r\n")
					if _, err := reader.ReadString('\n'); err != nil {
						return
					}
					if reject {
						fmt.Fprint(conn, "a001 NO TLS unavailable\r\n")
						return
					}
					fmt.Fprint(conn, "a001 OK begin TLS\r\n")
				}
				secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, MinVersion: tls.VersionTLS12})
				secure.Handshake()
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func TestRunStartTLSAdapters(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	for _, protocol := range []string{starttls.Postgres, starttls.SMTP, starttls.IMAP} {
		t.Run(protocol, func(t *testing.T) {
			e := l.endpoint(t, serveStartTLS(t, protocol, leaf, false))
			e.StartTLS = protocol
			e.HTTP = nil
			target, err := Prepare(e)
			if err != nil {
				t.Fatal(err)
			}
			obs := Run(context.Background(), target, nil)
			if obs.Error != nil || obs.TLS == nil || len(obs.TLS.VerifiedChain) == 0 || obs.StartTLS != protocol {
				t.Fatalf("STARTTLS observation = %+v", obs)
			}
		})
	}
}

func TestRunDetectsSMTPStartTLSStripping(t *testing.T) {
	l := newLab(t)
	leaf := l.ca.Localhost(time.Time{})
	e := l.endpoint(t, serveStartTLS(t, starttls.SMTP, leaf, true))
	e.StartTLS = starttls.SMTP
	e.HTTP = nil
	target, err := Prepare(e)
	if err != nil {
		t.Fatal(err)
	}
	obs := Run(context.Background(), target, nil)
	if obs.TLS != nil || obs.Error == nil || obs.Error.Kind != KindProtocol || obs.Error.Stage != StageHandshake {
		t.Fatalf("stripped STARTTLS observation = %+v", obs)
	}
}
