// Package monitor delivers durable monitoring events to a webhook.
package monitor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
)

type Webhook struct {
	url    string
	key    []byte
	sinkID string
	client *http.Client
}

// NewWebhook permits HTTPS destinations and literal loopback HTTP for labs.
// The secret is raw file bytes, including any newline. An optional CA bundle
// adds trust roots for private HTTPS receivers.
func NewWebhook(rawURL, secretFile, caFile string) (*Webhook, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("webhook URL must have a host and no userinfo or fragment")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("webhook requires HTTPS or literal loopback HTTP")
		}
		if caFile != "" {
			return nil, errors.New("webhook CA file requires an HTTPS destination")
		}
	}
	file, err := os.Open(secretFile)
	if err != nil {
		return nil, fmt.Errorf("open webhook secret file: %w", err)
	}
	key, readErr := io.ReadAll(io.LimitReader(file, 65537))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, fmt.Errorf("read webhook secret file: %w", err)
	}
	if len(key) < 16 || len(key) > 65536 {
		return nil, errors.New("webhook secret file must contain 16 to 65536 bytes")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read webhook CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system certificate roots: %w", err)
		}
		if roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("webhook CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	sum := sha256.Sum256([]byte(rawURL))
	return &Webhook{
		url: rawURL, key: key, sinkID: hex.EncodeToString(sum[:]),
		client: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (w *Webhook) SinkID() string { return w.sinkID }

// CloseIdleConnections releases connections owned by the webhook transport.
func (w *Webhook) CloseIdleConnections() { w.client.CloseIdleConnections() }

// DeliverPending sends up to 32 events in order, stopping on the first error.
// A non-2xx response leaves the failed event pending.
func (w *Webhook) DeliverPending(ctx context.Context, store *history.Store, profile string) error {
	for i := 0; i < 32; i++ {
		event, err := store.PendingMonitorEvent(profile)
		if err != nil {
			return err
		}
		if event == nil {
			return nil
		}
		if event.SinkID != w.sinkID {
			return errors.New("pending webhook event belongs to a different destination")
		}
		mac := hmac.New(sha256.New, w.key)
		mac.Write(event.Payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(event.Payload))
		if err != nil {
			return fmt.Errorf("create webhook request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-TLSWatch-Event-ID", event.ID)
		req.Header.Set("X-TLSWatch-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		resp, err := w.client.Do(req)
		if err != nil {
			// net/http errors can contain the configured URL and its query.
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
			return fmt.Errorf("deliver webhook event %s: %w", event.ID, err)
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		closeErr := resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("deliver webhook event %s: HTTP %s", event.ID, strings.TrimSpace(resp.Status))
		}
		if err := errors.Join(readErr, closeErr); err != nil {
			return fmt.Errorf("read webhook response for event %s: %w", event.ID, err)
		}
		if err := store.AcknowledgeMonitorEvent(event.ID); err != nil {
			return err
		}
	}
	return nil
}
