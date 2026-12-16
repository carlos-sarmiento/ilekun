package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// ErrorPreviewBytes bounds HTTPError.Body, the preview kept of an upstream's
// error response.
const ErrorPreviewBytes = 512

// HTTPError is a non-JSON-RPC HTTP failure from an upstream.
type HTTPError struct {
	Status int
	// Body is a short preview of the response (at most ErrorPreviewBytes),
	// the only part Error() and health diagnostics show.
	Body string
	// Refusal is a 401 or 403 answer's whole JSON object, at most
	// maxRefusalObject bytes, kept apart from Body so the gateway can hand
	// the agent the upstream's whole error and grant to request. Empty
	// otherwise.
	Refusal string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("upstream HTTP %d", e.Status)
	}
	return fmt.Sprintf("upstream HTTP %d: %s", e.Status, e.Body)
}

// redactURL drops the query from the URL a failed request's error names. The
// error reaches health details and logs, and a configured query may carry a
// secret.
func redactURL(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	if u, perr := url.Parse(ue.URL); perr == nil && (u.RawQuery != "" || u.ForceQuery) {
		u.RawQuery, u.ForceQuery = "", false
		ue.URL = u.String() + "?[redacted]"
	}
	return err
}

var errStreamUnsupported = errors.New("upstream has no GET stream")

type httpTransport struct {
	c      *Client
	client *http.Client

	mu        sync.Mutex
	sessionID string
	version   string
	modern    bool
}

func newHTTPTransport(c *Client) *httpTransport {
	hc := c.cfg.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return &httpTransport{c: c, client: hc}
}

func (t *httpTransport) setSession(id, version string, modern bool) {
	t.mu.Lock()
	t.sessionID, t.version, t.modern = id, version, modern
	t.mu.Unlock()
}

func (t *httpTransport) setVersion(v string) {
	t.mu.Lock()
	t.version = v
	t.mu.Unlock()
}

func (t *httpTransport) state() (string, string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sessionID, t.version, t.modern
}

func (t *httpTransport) close() {}

// newRequest builds a signed HTTP request for msg (nil for GET/DELETE).
func (t *httpTransport) newRequest(ctx context.Context, method string, msg *wire.Message, so sendOpts, modernProbe bool) (*http.Request, error) {
	var body []byte
	if msg != nil {
		body = msg.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, t.c.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if msg == nil {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	for k, vs := range t.c.cfg.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	for k, vs := range so.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	sid, version, modern := t.state()
	if modernProbe {
		modern, version, sid = true, wire.VersionModern, ""
	}
	switch method {
	case http.MethodPost:
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	case http.MethodGet:
		req.Header.Set("Accept", "text/event-stream")
	}
	if version != "" && (msg == nil || msg.Method != "initialize") {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	if !modern && sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if modern && msg != nil && msg.Method != "" {
		req.Header.Set("Mcp-Method", msg.Method)
		if name, ok := headerName(msg); ok {
			req.Header.Set("Mcp-Name", wire.EncodeHeaderValue(name))
		}
	}
	if so.sign != nil {
		if err := so.sign(ctx, req, body); err != nil {
			return nil, err
		}
	}
	return req, nil
}

// headerName returns the Mcp-Name value of a request.
func headerName(m *wire.Message) (string, bool) {
	if !m.IsRequest() {
		return "", false
	}
	p := wire.MustObject(m.Params)
	switch m.Method {
	case "tools/call", "prompts/get":
		return p.String("name"), true
	case "resources/read":
		return p.String("uri"), true
	case "tasks/get", "tasks/update", "tasks/cancel":
		return p.String("taskId"), true
	}
	return "", false
}

func (t *httpTransport) roundTrip(ctx context.Context, msg *wire.Message, so sendOpts, p *pending) (*wire.Message, error) {
	probe := msg.Method == "server/discover"
	req, err := t.newRequest(ctx, http.MethodPost, msg, so, probe)
	if err != nil {
		return nil, err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, redactURL(err)
	}
	defer resp.Body.Close()
	if msg.Method == "initialize" {
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			t.mu.Lock()
			t.sessionID = sid
			t.mu.Unlock()
		}
	}
	limit := t.c.cfg.MaxMessage
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusNotFound {
		if sid, _, modern := t.state(); sid != "" && !modern && msg.Method != "initialize" {
			return nil, errSessionExpired
		}
	}
	// A redirect is never followed (the engine's client stops at it, so
	// credential headers stay with the configured URL) and is never a
	// JSON-RPC answer, whatever its body.
	if resp.StatusCode >= 300 && (ct != "application/json" || resp.StatusCode < 400) {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, ErrorPreviewBytes))
		return nil, &HTTPError{Status: resp.StatusCode, Body: string(bytes.TrimSpace(b))}
	}
	switch ct {
	case "text/event-stream":
		r := wire.NewSSEReader(resp.Body, limit)
		for {
			ev, err := r.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
			m, err := wire.Decode(ev.Data)
			if err != nil {
				continue
			}
			if m.IsResponse() && wire.IDKey(m.ID) == wire.IDKey(msg.ID) {
				return m, nil
			}
			p.deliver(m)
		}
	default:
		b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil {
			return nil, err
		}
		if len(b) > limit {
			return nil, wire.ErrTooLarge
		}
		m, err := wire.Decode(b)
		if err != nil {
			if resp.StatusCode >= 300 {
				return nil, &HTTPError{Status: resp.StatusCode, Body: truncate(string(bytes.TrimSpace(b)), ErrorPreviewBytes), Refusal: refusal(resp.StatusCode, bytes.TrimSpace(b))}
			}
			return nil, fmt.Errorf("upstream sent invalid JSON-RPC: %w", err)
		}
		if m.Error == nil && resp.StatusCode >= 300 {
			// A JSON body that isn't JSON-RPC, such as {"detail": "..."},
			// carries the reason.
			return nil, &HTTPError{Status: resp.StatusCode, Body: truncate(string(bytes.TrimSpace(b)), ErrorPreviewBytes), Refusal: refusal(resp.StatusCode, bytes.TrimSpace(b))}
		}
		return m, nil
	}
}

// maxRefusalObject bounds a JSON refusal object kept whole: enough for a
// service's explanation and the grant to request, which an agent needs
// intact to recover. A cut object would be an invalid JSON prefix.
const maxRefusalObject = 16 << 10

// refusal is a 401 or 403 answer's JSON object whole when it fits
// maxRefusalObject, and "" for any other status or body.
func refusal(status int, b []byte) string {
	if (status == http.StatusUnauthorized || status == http.StatusForbidden) &&
		len(b) <= maxRefusalObject && len(b) > 0 && b[0] == '{' && json.Valid(b) {
		return string(b)
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (t *httpTransport) send(ctx context.Context, msg *wire.Message, so sendOpts) error {
	req, err := t.newRequest(ctx, http.MethodPost, msg, so, false)
	if err != nil {
		return err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return redactURL(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &HTTPError{Status: resp.StatusCode}
	}
	return nil
}

// getStream runs the legacy GET notification stream until it ends.
func (t *httpTransport) getStream(ctx context.Context, sign SignFunc, deliver func(*wire.Message), opened func()) error {
	req, err := t.newRequest(ctx, http.MethodGet, nil, sendOpts{sign: sign}, false)
	if err != nil {
		return err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return redactURL(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusMethodNotAllowed:
		return errStreamUnsupported
	case resp.StatusCode == http.StatusNotFound:
		return errSessionExpired
	case resp.StatusCode >= 300:
		return &HTTPError{Status: resp.StatusCode}
	}
	opened()
	r := wire.NewSSEReader(resp.Body, t.c.cfg.MaxMessage)
	for {
		ev, err := r.Next()
		if err != nil {
			return err
		}
		m, err := wire.Decode(ev.Data)
		if err != nil {
			continue
		}
		deliver(m)
	}
}

func (t *httpTransport) deleteSession(ctx context.Context, sign SignFunc) {
	sid, _, modern := t.state()
	if sid == "" || modern {
		return
	}
	req, err := t.newRequest(ctx, http.MethodDelete, nil, sendOpts{sign: sign}, false)
	if err != nil {
		return
	}
	resp, err := t.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}
