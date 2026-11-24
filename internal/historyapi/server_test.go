package historyapi

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestListenRequiresLiteralLoopbackAddress(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0:8080",
		":8080",
		"localhost:8080",
		"example.com:8080",
		"127.0.0.1:65536",
	} {
		if listener, err := Listen(address); err == nil {
			listener.Close()
			t.Errorf("Listen(%q) succeeded", address)
		}
	}
	listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ip := listener.Addr().(*net.TCPAddr).IP; !ip.IsLoopback() {
		t.Errorf("listener bound to non-loopback IP %s", ip)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestServeShutsDownOnContextCancellation(t *testing.T) {
	listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, listener, handler) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}
