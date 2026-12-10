package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/upstream"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
)

// Ilekun's discovery identity, ilekun.gateway. Health
// checks list every enabled Nebartva-kind server under it with a one-shot
// client of its own, so principals' connections never carry it. Only
// discovery leaves Ilekun under it: gatewaySigner refuses everything else
// before the request is sent, and the Attester refuses it again.

// gatewayCapabilities are what Ilekun declares under the gateway identity:
// nothing, because it answers no server requests.
var gatewayCapabilities = json.RawMessage(`{}`)

// gatewaySigner signs a request for service as ilekun.gateway after
// checking it is discovery.
func (e *Engine) gatewaySigner(service string) upstream.SignFunc {
	return GatewaySigner(e.opts.Attester, e.opts.Gateway, service, e.log)
}

// GatewaySigner returns the SignFunc of every request Ilekun sends under
// its discovery identity gateway to the Nebartva service: it refuses
// anything core.CheckDiscovery doesn't allow with core.ErrDiscoveryOnly,
// before the attester is asked and before any network I/O, and has att
// sign the rest. The engine signs with it; it is exported for the
// full-stack tests.
func GatewaySigner(att core.Attester, gateway core.Principal, service string, log *slog.Logger) upstream.SignFunc {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	in := core.Inbound{Principal: gateway}
	return func(ctx context.Context, req *http.Request, body []byte) error {
		if err := core.CheckDiscovery(req.Method, body); err != nil {
			log.Error("refused a request under the gateway identity", "service", service, "err", err)
			return err
		}
		if att == nil {
			return core.ErrNebartvaUnavailable
		}
		v, err := att.AttestUpstream(ctx, in, service, req, body)
		if err != nil {
			return err
		}
		req.Header.Set("Nebartva-Request", v)
		return nil
	}
}

// gatewayEnabled reports whether Nebartva-kind servers are listed as
// ilekun.gateway.
func (e *Engine) gatewayEnabled() bool {
	return e.opts.Gateway.Kind == core.PrincipalGateway && e.opts.Gateway.ID != "" && e.opts.Attester != nil
}

// gatewayClient returns a one-shot discovery client for srv.
func (e *Engine) gatewayClient(srv core.Server) *upstream.Client {
	return upstream.New(upstream.Config{
		Name:         srv.Alias,
		Transport:    string(core.TransportHTTP),
		URL:          srv.URL,
		HTTPClient:   e.http,
		Generation:   srv.Generation,
		ClientInfo:   e.serverInfo(),
		Capabilities: gatewayCapabilities,
		Sign:         e.gatewaySigner(srv.NebartvaService),
		Discovery:    true,
		Logger:       e.log,
		MaxMessage:   maxUpstreamMsg,
	})
}

// gatewayList lists srv's tools as ilekun.gateway. It also returns the
// protocol version the connection negotiated, if it got that far.
func (e *Engine) gatewayList(ctx context.Context, srv core.Server) ([]json.RawMessage, string, error) {
	c := e.gatewayClient(srv)
	defer c.Close()
	o := &upstream.CallOptions{Background: true, ClientCapabilities: gatewayCapabilities}
	if err := c.Connect(ctx, nil); err != nil {
		return nil, "", err
	}
	_, version, caps := c.Info()
	e.noteCompanion(srv, caps)
	if !supports(caps, "tools/list") {
		return []json.RawMessage{}, version, nil
	}
	items, _, err := listPages(ctx, c, "tools/list", o)
	if err == nil {
		// The same gate as a shared listing takes, so a tool a
		// strict client rejects is never served or recorded as a listing.
		var excluded []excludedTool
		items, excluded = sanitizeTools(items)
		e.noteToolExclusions(srv.Alias, excluded)
	}
	if items == nil && err == nil {
		items = []json.RawMessage{}
	}
	return items, version, err
}

// checkNebartva checks a Nebartva-kind server by listing it as
// ilekun.gateway. A server that verifies the identity but wants a grant
// is "needs grant". Without Nebartva, or when the server refuses the
// identity, the check falls back to an unauthenticated reachability
// request.
func (e *Engine) checkNebartva(ctx context.Context, srv core.Server) checkResult {
	if !e.gatewayEnabled() {
		return e.checkReachable(ctx, srv)
	}
	id := e.opts.Gateway.ID
	items, version, err := e.gatewayList(ctx, srv)
	if err == nil {
		e.recordGatewayListing(srv.Alias, items)
		return checkResult{ok: true, state: core.HealthHealthy, gateway: true, listed: true, generation: version,
			detail: fmt.Sprintf("Listed %s as %s.", plural(len(items), "tool"), id)}
	}
	var httpErr *upstream.HTTPError
	var rpcErr *wire.Error
	switch {
	case errors.Is(err, core.ErrNebartvaUnavailable):
		return e.checkReachable(ctx, srv)
	case errors.As(err, &httpErr) && httpErr.Status == http.StatusForbidden,
		errors.As(err, &rpcErr) && grantText.MatchString(rpcErr.Message):
		reason := refusalReason(err)
		return checkResult{ok: true, state: core.HealthNeedsGrant, gateway: true, generation: version,
			detail: fmt.Sprintf("Answers %s but needs a grant to list its tools: %s.", id, reason),
			err:    "listing as " + id + " refused: " + reason}
	case errors.As(err, &httpErr) && httpErr.Status == http.StatusUnauthorized:
		reason := refusalReason(err)
		res := e.checkReachable(ctx, srv)
		if res.ok {
			res.gateway = true
			res.detail = fmt.Sprintf("Answers, but refused %s (HTTP 401: %s), so Ilekun can't list its tools.", id, reason)
		}
		if res.err == "" {
			res.err = id + " refused: " + reason
		}
		return res
	}
	return downResult(err)
}

// grantText matches a JSON-RPC error message that refuses for want of a
// grant rather than failing.
var grantText = regexp.MustCompile(`(?i)\b(grant|forbidden|permission|not authori[sz]ed|denied)\b`)

// refusalReason is the server's own words for a refusal, short and
// without JSON wrapping, for health details.
func refusalReason(err error) string {
	text, _ := refusalText(err, refusalReasonRunes)
	return text
}

// refusalReasonRunes bounds a refusal in a health detail. The error an
// agent's call returns carries the upstream's original refusal instead
// (originalRefusal).
const refusalReasonRunes = 200

// refusalText is the server's own words for a refusal, at most limit
// runes and without JSON wrapping: the detail, message, error, reason or
// error_description field of a JSON body, or the body's text. A message
// comes before error because servers that send both put a code in error
// and the explanation in message. cut says whether the text was shortened.
func refusalText(err error, limit int) (text string, cut bool) {
	var httpErr *upstream.HTTPError
	var rpcErr *wire.Error
	switch {
	case errors.As(err, &httpErr):
		text = strings.TrimSpace(httpErr.Body)
		if httpErr.Refusal != "" {
			text = httpErr.Refusal
		}
		var body map[string]json.RawMessage
		if json.Unmarshal([]byte(text), &body) == nil {
			text = ""
			for _, key := range []string{"detail", "message", "error", "reason", "error_description"} {
				if s := reasonText(body[key]); s != "" {
					text = s
					break
				}
			}
		}
		if text == "" {
			text = fmt.Sprintf("HTTP %d", httpErr.Status)
		}
	case errors.As(err, &rpcErr):
		text = rpcErr.Message
	default:
		text = err.Error()
	}
	text = strings.Join(strings.Fields(text), " ")
	cut = len([]rune(text)) > limit
	return strings.TrimRight(truncateText(text, limit), "."), cut
}

// reasonText reads a string, or an object's message, code or reason.
func reasonText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		for _, key := range []string{"message", "reason", "code"} {
			if s := reasonText(obj[key]); s != "" {
				return s
			}
		}
	}
	return ""
}

// recordGatewayListing keeps a gateway listing as the server's listing.
func (e *Engine) recordGatewayListing(alias string, items []json.RawMessage) {
	sum := sha256.Sum256(wire.RawArray(items))
	e.mu.Lock()
	if _, tracked := e.health[alias]; !tracked {
		e.mu.Unlock()
		return
	}
	l, save := e.noteListingLocked(alias, "", items, sum)
	e.mu.Unlock()
	if save {
		e.saveListing(l)
	}
}
