package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

type countedDialer struct {
	conn *handshakeConn
}

func (d *countedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.conn = &handshakeConn{Conn: raw}
	return d.conn, nil
}

func TestHandshakeByteCountsExcludeHTTP(t *testing.T) {
	l := newLab(t)
	address := l.serve(t, l.ca.Localhost(time.Time{}), nil)
	target, err := Prepare(l.endpoint(t, address))
	if err != nil {
		t.Fatal(err)
	}
	dialer := &countedDialer{}
	obs := Run(context.Background(), target, dialer)
	if obs.Error != nil || obs.HTTP == nil || obs.Timings.HandshakeRXBytes == nil || obs.Timings.HandshakeTXBytes == nil {
		t.Fatalf("observation = %+v", obs)
	}
	if *obs.Timings.HandshakeRXBytes >= dialer.conn.rx.Load() ||
		*obs.Timings.HandshakeTXBytes+50 >= dialer.conn.tx.Load() {
		t.Fatalf("handshake RX/TX %d/%d, total socket RX/TX %d/%d",
			*obs.Timings.HandshakeRXBytes, *obs.Timings.HandshakeTXBytes, dialer.conn.rx.Load(), dialer.conn.tx.Load())
	}
}
