package starttls

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestUpgradeProtocols(t *testing.T) {
	tests := []struct {
		name   string
		server func(net.Conn) error
	}{
		{Postgres, func(conn net.Conn) error {
			request := make([]byte, 8)
			if _, err := io.ReadFull(conn, request); err != nil {
				return err
			}
			if !bytes.Equal(request, []byte{0, 0, 0, 8, 4, 210, 22, 47}) {
				t.Errorf("PostgreSQL request = %v", request)
			}
			_, err := conn.Write([]byte{'S'})
			return err
		}},
		{SMTP, func(conn net.Conn) error {
			reader := bufio.NewReader(conn)
			if _, err := io.WriteString(conn, "220-mail.example ESMTP\r\n220 ready\r\n"); err != nil {
				return err
			}
			if line, err := reader.ReadString('\n'); err != nil || line != "EHLO tlswatch.invalid\r\n" {
				t.Errorf("EHLO = %q, err = %v", line, err)
				return err
			}
			if _, err := io.WriteString(conn, "250-mail.example\r\n250 STARTTLS\r\n"); err != nil {
				return err
			}
			if line, err := reader.ReadString('\n'); err != nil || line != "STARTTLS\r\n" {
				t.Errorf("STARTTLS = %q, err = %v", line, err)
				return err
			}
			_, err := io.WriteString(conn, "220 begin TLS\r\n")
			return err
		}},
		{IMAP, func(conn net.Conn) error {
			reader := bufio.NewReader(conn)
			if _, err := io.WriteString(conn, "* OK imap.example ready\r\n"); err != nil {
				return err
			}
			if line, err := reader.ReadString('\n'); err != nil || line != "a001 STARTTLS\r\n" {
				t.Errorf("IMAP command = %q, err = %v", line, err)
				return err
			}
			_, err := io.WriteString(conn, "* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK Begin TLS negotiation now\r\n")
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				done <- tt.server(server)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := Upgrade(ctx, client, tt.name); err != nil {
				t.Fatalf("Upgrade: %v", err)
			}
			client.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpgradeRejectsBufferedPlaintextAfterTLSAcceptance(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		reader := bufio.NewReader(server)
		io.WriteString(server, "* OK ready\r\n")
		reader.ReadString('\n')
		io.WriteString(server, "a001 OK begin TLS\r\nunexpected plaintext")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := Upgrade(ctx, client, IMAP); err == nil {
		t.Fatal("Upgrade accepted buffered plaintext after IMAP STARTTLS acceptance")
	}
}

func TestUpgradeRejectsStrippingAndMalformedReplies(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		steps    []string
	}{
		{"PostgreSQL refusal", Postgres, []string{"N"}},
		{"SMTP refusal", SMTP, []string{"220 ready\r\n", "250 hello\r\n", "454 TLS unavailable\r\n"}},
		{"IMAP refusal", IMAP, []string{"* OK ready\r\n", "a001 NO TLS unavailable\r\n"}},
		{"bad SMTP reply", SMTP, []string{"hello\r\n"}},
		{"bad IMAP tag", IMAP, []string{"* OK ready\r\n", "x001 OK starttls\r\n"}},
		{"invalid line ending", IMAP, []string{"* OK ready\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				reader := bufio.NewReader(server)
				if tt.protocol == Postgres {
					request := make([]byte, 8)
					io.ReadFull(reader, request)
					server.Write([]byte(tt.steps[0]))
					return
				}
				for i, response := range tt.steps {
					if i == 1 && tt.protocol == SMTP || i == 1 && tt.protocol == IMAP {
						reader.ReadString('\n')
					}
					if i == 2 && tt.protocol == SMTP {
						reader.ReadString('\n')
					}
					io.WriteString(server, response)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := Upgrade(ctx, client, tt.protocol)
			client.Close()
			if err == nil {
				t.Fatal("Upgrade succeeded")
			}
		})
	}
}

func TestUpgradeContextDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Upgrade(ctx, client, Postgres)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("deadline result = %v after %s", err, time.Since(start))
	}
}
