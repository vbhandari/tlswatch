// Package monitor delivers durable monitoring events to a webhook.
package monitor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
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
// The secret is raw file bytes, including any newline.
func NewWebhook(rawURL, secretFile string) (*Webhook, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("webhook URL must have a host and no userinfo or fragment")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("webhook requires HTTPS or literal loopback HTTP")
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
	sum := sha256.Sum256([]byte(rawURL))
	return &Webhook{
		url: rawURL, key: key, sinkID: hex.EncodeToString(sum[:]),
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (w *Webhook) SinkID() string { return w.sinkID }

// DeliverPending sends in order. A non-2xx response leaves the event pending.
func (w *Webhook) DeliverPending(ctx context.Context, store *history.Store, profile string) error {
	for {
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
}
