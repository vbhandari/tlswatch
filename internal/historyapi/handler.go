// Package historyapi exposes a versioned, read-only HTTP API for check history.
package historyapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

const (
	apiVersion     = 1
	defaultLimit   = 50
	maxLimit       = 1000
	maxFilterBytes = 512
	maxCursorBytes = 256
)

const (
	pathHealth  = "/api/v1/healthz"
	pathHistory = "/api/v1/history"
)

type handler struct {
	reader   history.Reader
	bindHost string
	port     string
	local    bool
}

// NewHandler creates an HTTP handler for requests addressed to listenerAddr.
// The listener must have been created by Listen.
func NewHandler(reader history.Reader, listenerAddr net.Addr) (http.Handler, error) {
	if reader == nil {
		return nil, errors.New("history reader is required")
	}
	tcpAddr, ok := listenerAddr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		return nil, errors.New("history API requires a loopback TCP listener")
	}
	return &handler{
		reader:   reader,
		bindHost: tcpAddr.IP.String(),
		port:     strconv.Itoa(tcpAddr.Port),
		local:    true,
	}, nil
}

// NewRemoteHandler binds Host validation to the configured public hostname.
func NewRemoteHandler(reader history.Reader, listenerAddr net.Addr, host string) (http.Handler, error) {
	if reader == nil {
		return nil, errors.New("history reader is required")
	}
	tcpAddr, ok := listenerAddr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || host == "" || strings.ContainsAny(host, "/\\:@[] \t\r\n") && net.ParseIP(host) == nil {
		return nil, errors.New("remote history API requires a TCP listener and a single hostname or IP")
	}
	return &handler{reader: reader, bindHost: host, port: strconv.Itoa(tcpAddr.Port)}, nil
}

type endpoint struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
}

type item struct {
	CheckID     int64             `json:"check_id"`
	RunID       int64             `json:"run_id"`
	CheckedAt   time.Time         `json:"checked_at"`
	Endpoint    endpoint          `json:"endpoint"`
	Decision    policy.Status     `json:"decision"`
	Findings    []policy.Finding  `json:"findings"`
	Observation probe.Observation `json:"observation"`
	Drift       *report.Drift     `json:"drift,omitempty"`
}

type historyResponse struct {
	APIVersion int    `json:"api_version"`
	Items      []item `json:"items"`
	Page       page   `json:"page"`
}

type page struct {
	Limit      int    `json:"limit"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type healthResponse struct {
	APIVersion int    `json:"api_version"`
	Status     string `json:"status"`
}

type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.allowedHost(r.Host) {
		writeProblem(w, http.StatusMisdirectedRequest, "Misdirected Request", "request host does not match the configured listener")
		return
	}
	switch r.URL.Path {
	case "/explorer", "/explorer/", "/explorer.js", "/explorer.css":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		serveExplorer(w, r)
	case pathHealth:
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		writeJSON(w, http.StatusOK, healthResponse{APIVersion: apiVersion, Status: "ok"})
	case pathHistory:
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		h.getHistory(w, r)
	default:
		writeProblem(w, http.StatusNotFound, "Not Found", "the requested API resource does not exist")
	}
}

func (h *handler) allowedHost(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		defaultPort := (h.local && h.port == "80") || (!h.local && h.port == "443")
		if !defaultPort {
			return false
		}
		host, port = value, h.port
		if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
			host = value[1 : len(value)-1]
			if net.ParseIP(host) == nil {
				return false
			}
		} else if strings.ContainsAny(value, "[]:") {
			return false
		}
	}
	if port != h.port {
		return false
	}
	return sameHost(host, h.bindHost) || (h.local && strings.EqualFold(host, "localhost"))
}

func sameHost(host, configured string) bool {
	hostIP := net.ParseIP(host)
	configuredIP := net.ParseIP(configured)
	if hostIP != nil && configuredIP != nil {
		return hostIP.Equal(configuredIP)
	}
	return strings.EqualFold(host, configured)
}

func (h *handler) getHistory(w http.ResponseWriter, r *http.Request) {
	filter, limit, cursor, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Invalid Request", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := h.reader.HistoryPage(ctx, filter, limit, cursor)
	if errors.Is(err, history.ErrInvalidCursor) {
		writeProblem(w, http.StatusBadRequest, "Invalid Request", "cursor is invalid or does not match the supplied filters")
		return
	}
	if err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "History Unavailable", "history could not be read")
		return
	}
	items := make([]item, 0, len(result.Entries))
	for _, entry := range result.Entries {
		observation := entry.Result.Observation
		findings := entry.Result.Findings
		if findings == nil {
			findings = []policy.Finding{}
		}
		if observation.TLS != nil && observation.TLS.VerifiedChain == nil {
			tlsState := *observation.TLS
			tlsState.VerifiedChain = []probe.Certificate{}
			observation.TLS = &tlsState
		}
		drift := entry.Result.Drift
		if drift != nil && drift.Changes == nil {
			driftCopy := *drift
			driftCopy.Changes = []report.DriftChange{}
			drift = &driftCopy
		}
		items = append(items, item{
			CheckID:   entry.CheckID,
			RunID:     entry.RunID,
			CheckedAt: entry.CheckedAt,
			Endpoint: endpoint{
				Name:       entry.Result.Endpoint,
				Address:    observation.Address,
				ServerName: observation.ServerName,
			},
			Decision:    entry.Result.Decision,
			Findings:    findings,
			Observation: observation,
			Drift:       drift,
		})
	}
	writeJSON(w, http.StatusOK, historyResponse{
		APIVersion: apiVersion,
		Items:      items,
		Page:       page{Limit: limit, NextCursor: result.NextCursor},
	})
}

func parseQuery(raw string) (history.Filter, int, string, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return history.Filter{}, 0, "", errors.New("query string is malformed")
	}
	for key, values := range query {
		switch key {
		case "endpoint", "address", "server_name", "limit", "cursor":
			if len(values) != 1 {
				return history.Filter{}, 0, "", fmt.Errorf("%s must be specified at most once", key)
			}
		default:
			return history.Filter{}, 0, "", fmt.Errorf("unknown query parameter %q", key)
		}
	}
	value := func(key string) string {
		values := query[key]
		if len(values) == 0 {
			return ""
		}
		return values[0]
	}
	filter := history.Filter{
		Endpoint:   value("endpoint"),
		Address:    value("address"),
		ServerName: value("server_name"),
	}
	for key, field := range map[string]string{
		"endpoint": filter.Endpoint, "address": filter.Address, "server_name": filter.ServerName,
	} {
		if _, specified := query[key]; specified && field == "" {
			return history.Filter{}, 0, "", fmt.Errorf("%s must not be empty", key)
		}
		if len(field) > maxFilterBytes {
			return history.Filter{}, 0, "", fmt.Errorf("%s exceeds %d bytes", key, maxFilterBytes)
		}
	}
	limit := defaultLimit
	if rawLimit, specified := query["limit"]; specified {
		if rawLimit[0] == "" {
			return history.Filter{}, 0, "", errors.New("limit must not be empty")
		}
		limit, err = strconv.Atoi(rawLimit[0])
		if err != nil || limit < 1 || limit > maxLimit {
			return history.Filter{}, 0, "", fmt.Errorf("limit must be from 1 to %d", maxLimit)
		}
	}
	cursor := value("cursor")
	if values, specified := query["cursor"]; specified && values[0] == "" {
		return history.Filter{}, 0, "", errors.New("cursor must not be empty")
	}
	if len(cursor) > maxCursorBytes {
		return history.Filter{}, 0, "", fmt.Errorf("cursor exceeds %d bytes", maxCursorBytes)
	}
	return filter, limit, cursor, nil
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	writeProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "only GET is supported")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "response could not be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	setSafeHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	value := problem{Type: "about:blank", Title: title, Status: status, Detail: detail}
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, http.StatusText(status), status)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	setSafeHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func setSafeHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
