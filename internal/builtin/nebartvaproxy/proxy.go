// Package nebartvaproxy is the built-in "nebartva" server: Nebartva's
// authority MCP tools (list_services, request_grant, grant_status,
// release_grant) for every agent and token principal, in every catalog.
//
// The authority MCP is stateless JSON-RPC over plain JSON POST: it needs no
// initialize and answers each request with one JSON object. For a token
// principal, Ilekun signs the Agent-Session and Agent-Approval-Assertion
// headers it reads identity from. For an agent, Ilekun sends a relayed
// attestation of the exact request in Nebartva-Request instead, nesting the
// agent's inbound attestation; Nebartva then takes the identity, and the
// approval channel, only from that.
package nebartvaproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/nebartva/mint"
)

const (
	// Alias is the built-in server's alias.
	Alias = "nebartva"

	toolsTTL             = time.Minute
	maximumResponseBytes = 1024 * 1024
	defaultTimeout       = 60 * time.Second
)

// Builtin implements core.Builtin by forwarding to Nebartva's authority MCP.
type Builtin struct {
	proxy core.AuthorityProxy
	http  *http.Client
	now   func() time.Time

	mu        sync.Mutex
	tools     []json.RawMessage
	fetchedAt time.Time
}

var _ core.Builtin = (*Builtin)(nil)

// New returns the built-in. httpClient may be nil for a client with a 60
// second timeout (request_grant waits on the service's validation callback)
// that does not follow redirects.
func New(proxy core.AuthorityProxy, httpClient *http.Client) *Builtin {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:       defaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Builtin{proxy: proxy, http: httpClient, now: time.Now}
}

// Alias implements core.Builtin.
func (b *Builtin) Alias() string { return Alias }

// Visible implements core.Builtin: every agent and token principal, on
// every path, without an assignment. Ilekun's discovery identity
// never has it.
func (b *Builtin) Visible(_ context.Context, p core.Principal) bool {
	return p.Kind == core.PrincipalToken || p.Kind == core.PrincipalAgent
}

// Capability implements core.Builtin. Nebartva itself decides every call.
func (b *Builtin) Capability(string, json.RawMessage) *core.Capability { return nil }

// Tools implements core.Builtin with the authority's tools/list, cached
// for a minute. Listing needs no identity.
func (b *Builtin) Tools(ctx context.Context, p core.Principal) ([]json.RawMessage, error) {
	if !b.Visible(ctx, p) {
		return nil, errors.New("nebartvaproxy: not available to this principal")
	}
	b.mu.Lock()
	if b.tools != nil && b.now().Sub(b.fetchedAt) < toolsTTL {
		tools := b.tools
		b.mu.Unlock()
		return tools, nil
	}
	b.mu.Unlock()

	result, err := b.call(ctx, "tools/list", json.RawMessage(`{}`), nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(result, &list); err != nil || list.Tools == nil {
		return nil, fmt.Errorf("%w: tools/list result invalid", core.ErrNebartvaUnavailable)
	}
	for _, tool := range list.Tools {
		var named struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(tool, &named) != nil || named.Name == "" {
			return nil, fmt.Errorf("%w: tools/list result invalid", core.ErrNebartvaUnavailable)
		}
	}
	b.mu.Lock()
	b.tools, b.fetchedAt = list.Tools, b.now()
	b.mu.Unlock()
	return list.Tools, nil
}

// Call implements core.Builtin. It forwards tools/call, with headers signed
// for a token principal or a relayed attestation for an agent, and returns
// the authority's CallToolResult unchanged, except that an agent whose
// session has no approval channel is also told what that means.
func (b *Builtin) Call(ctx context.Context, in core.Inbound, name string, arguments json.RawMessage) (json.RawMessage, error) {
	if !b.Visible(ctx, in.Principal) {
		return nil, errors.New("nebartvaproxy: not available to this principal")
	}
	if name == "" {
		return nil, errors.New("nebartvaproxy: tool name required")
	}
	params := struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}{Name: name, Arguments: arguments}
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("nebartvaproxy: arguments: %w", err)
	}
	var sign signFunc
	if in.Principal.Kind == core.PrincipalAgent {
		if in.Attestation == "" {
			return nil, errors.New("nebartvaproxy: agent call without an inbound attestation")
		}
		// The relayed attestation binds the exact request sent, so it is
		// minted once the request is built.
		sign = func(request *http.Request, body []byte) error {
			attestation, err := b.proxy.AuthorityAttestation(ctx, in, request, body)
			if err != nil {
				return err
			}
			request.Header.Set(mint.RequestHeader, attestation)
			return nil
		}
	} else {
		headers, err := b.proxy.AuthorityHeaders(ctx, in.Principal)
		if err != nil {
			return nil, err
		}
		sign = func(request *http.Request, _ []byte) error {
			for name, values := range headers {
				for _, value := range values {
					request.Header.Add(name, value)
				}
			}
			return nil
		}
	}
	result, err := b.call(ctx, "tools/call", encoded, sign)
	if err != nil || in.Principal.Kind != core.PrincipalAgent {
		return result, err
	}
	return explainChannel(result), nil
}

// ApprovalChannelRequired is the authority's error for a request_grant whose
// session names no approval channel: a headless session, such as a webhook
// run, which nobody can be asked from.
const ApprovalChannelRequired = "approval_channel_required"

// channelHelp is added to the authority's approval_channel_required answer.
const channelHelp = "Nebartva refused request_grant because this session has no approval channel " +
	"(approval_channel_required): it runs headless, so there is nobody to ask. " +
	"Ilekun does not supply one. Request the grant from an interactive session of this agent, " +
	"or ask the operator to grant it in Nebartva, then retry here."

// explainChannel appends channelHelp to a tool error whose JSON text is
// the authority's approval_channel_required. Any other result is returned
// unchanged.
func explainChannel(result json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	var content []json.RawMessage
	if json.Unmarshal(result, &fields) != nil || string(fields["isError"]) != "true" || json.Unmarshal(fields["content"], &content) != nil {
		return result
	}
	for _, raw := range content {
		var item struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		var detail struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &item) != nil || item.Type != "text" || json.Unmarshal([]byte(item.Text), &detail) != nil || detail.Error != ApprovalChannelRequired {
			continue
		}
		help, _ := json.Marshal(map[string]string{"type": "text", "text": channelHelp})
		fields["content"], _ = json.Marshal(append(content, help))
		if explained, err := json.Marshal(fields); err == nil {
			return explained
		}
		break
	}
	return result
}

// signFunc adds the caller's identity to a request to the authority; body
// is the request's exact body.
type signFunc func(request *http.Request, body []byte) error

// RPCError is a JSON-RPC error the authority returned, for example
// "Method not found" for an unknown tool.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("nebartva authority: %s (%d)", e.Message, e.Code)
}

// call sends one JSON-RPC request to the authority MCP, signed by sign when
// it isn't nil, and returns its result.
func (b *Builtin) call(ctx context.Context, method string, params json.RawMessage, sign signFunc) (json.RawMessage, error) {
	endpoint := b.proxy.AuthorityURL()
	if endpoint == "" {
		return nil, core.ErrNebartvaUnavailable
	}
	body, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}{"2.0", 1, method, params})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrNebartvaUnavailable, err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if sign != nil {
		if err := sign(request, body); err != nil {
			return nil, err
		}
	}
	response, err := b.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: authority MCP unreachable", core.ErrNebartvaUnavailable)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseBytes+1))
	if err != nil || len(data) > maximumResponseBytes {
		return nil, fmt.Errorf("%w: authority MCP answer unreadable", core.ErrNebartvaUnavailable)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: authority MCP answered status %d", core.ErrNebartvaUnavailable, response.StatusCode)
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("%w: authority MCP answered a non-JSON body", core.ErrNebartvaUnavailable)
	}
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *RPCError       `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil || envelope.JSONRPC != "2.0" || string(envelope.ID) != "1" {
		return nil, fmt.Errorf("%w: authority MCP answer invalid", core.ErrNebartvaUnavailable)
	}
	if envelope.Error != nil {
		return nil, envelope.Error
	}
	if len(envelope.Result) == 0 || envelope.Result[0] != '{' {
		return nil, fmt.Errorf("%w: authority MCP result invalid", core.ErrNebartvaUnavailable)
	}
	return envelope.Result, nil
}
