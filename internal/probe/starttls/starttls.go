// Package starttls upgrades supported cleartext protocols to TLS on an
// existing connection.
package starttls

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	Postgres = "postgres"
	SMTP     = "smtp"
	IMAP     = "imap"
)

const (
	maxLineBytes  = 512
	maxReplyLines = 100
)

var errRejected = errors.New("server rejected STARTTLS upgrade")

// Upgrade performs the selected protocol's cleartext TLS-upgrade exchange.
func Upgrade(ctx context.Context, conn net.Conn, protocol string) error {
	if ctx == nil || conn == nil {
		return errors.New("context and connection are required")
	}
	stop, err := setDeadline(ctx, conn)
	if err != nil {
		return err
	}
	defer func() {
		stop()
		conn.SetDeadline(time.Time{})
	}()

	reader := bufio.NewReaderSize(conn, maxLineBytes)
	switch protocol {
	case Postgres:
		err = postgres(reader, conn)
	case SMTP:
		err = smtp(reader, conn)
	case IMAP:
		err = imap(reader, conn)
	default:
		return fmt.Errorf("unsupported STARTTLS protocol %q", protocol)
	}
	if err != nil {
		return err
	}
	if reader.Buffered() > 0 {
		return fmt.Errorf("%w: unexpected plaintext buffered after STARTTLS response", errRejected)
	}
	return nil
}

func setDeadline(ctx context.Context, conn net.Conn) (func() bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set STARTTLS deadline: %w", err)
		}
	}
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Now())
	})
	return stop, nil
}

func postgres(reader *bufio.Reader, conn net.Conn) error {
	request := []byte{0, 0, 0, 8, 4, 210, 22, 47}
	if err := writeAll(conn, request); err != nil {
		return fmt.Errorf("send PostgreSQL SSLRequest: %w", err)
	}
	response, err := reader.ReadByte()
	if err != nil {
		return fmt.Errorf("read PostgreSQL SSLRequest response: %w", err)
	}
	if response != 'S' {
		return fmt.Errorf("%w: PostgreSQL SSLRequest response %q", errRejected, response)
	}
	return nil
}

func smtp(reader *bufio.Reader, conn net.Conn) error {
	if err := smtpReply(reader, 220); err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}
	if err := writeAll(conn, []byte("EHLO tlswatch.invalid\r\n")); err != nil {
		return fmt.Errorf("send SMTP EHLO: %w", err)
	}
	if err := smtpReply(reader, 250); err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}
	if err := writeAll(conn, []byte("STARTTLS\r\n")); err != nil {
		return fmt.Errorf("send SMTP STARTTLS: %w", err)
	}
	if err := smtpReply(reader, 220); err != nil {
		return fmt.Errorf("SMTP STARTTLS: %w", err)
	}
	return nil
}

func smtpReply(reader *bufio.Reader, expected int) error {
	for i := 0; i < maxReplyLines; i++ {
		line, err := readLine(reader)
		if err != nil {
			return err
		}
		if len(line) < 5 {
			return errors.New("malformed SMTP reply")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil || line[3] != '-' && line[3] != ' ' {
			return errors.New("malformed SMTP reply code")
		}
		if code != expected {
			return fmt.Errorf("%w: SMTP replied %d", errRejected, code)
		}
		if line[3] == ' ' {
			return nil
		}
	}
	return errors.New("SMTP multiline reply exceeds line limit")
}

func imap(reader *bufio.Reader, conn net.Conn) error {
	greeting, err := readLine(reader)
	if err != nil {
		return fmt.Errorf("IMAP greeting: %w", err)
	}
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK ") {
		return fmt.Errorf("%w: invalid IMAP greeting", errRejected)
	}
	if err := writeAll(conn, []byte("a001 STARTTLS\r\n")); err != nil {
		return fmt.Errorf("send IMAP STARTTLS: %w", err)
	}
	for i := 0; i < maxReplyLines; i++ {
		reply, err := readLine(reader)
		if err != nil {
			return fmt.Errorf("IMAP STARTTLS: %w", err)
		}
		if strings.HasPrefix(reply, "* ") {
			continue
		}
		fields := strings.Fields(reply)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "a001") {
			return fmt.Errorf("%w: invalid IMAP tagged response", errRejected)
		}
		if !strings.EqualFold(fields[1], "OK") {
			return fmt.Errorf("%w: IMAP replied %s", errRejected, fields[1])
		}
		return nil
	}
	return errors.New("IMAP response exceeds line limit")
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func readLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("protocol line exceeds 512 bytes")
	}
	if err != nil {
		return "", err
	}
	if len(line) > maxLineBytes {
		return "", errors.New("protocol line exceeds 512 bytes")
	}
	if !strings.HasSuffix(string(line), "\r\n") {
		return "", errors.New("protocol line is not CRLF-terminated")
	}
	return string(line[:len(line)-2]), nil
}
