package mcp

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/mcp/wire"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

const fileServicesTool = "ilekun__file_services"
const signHTTPTool = "ilekun__sign_http_request"

func selfTransferTool(name string) bool { return name == fileServicesTool || name == signHTTPTool }
func (e *Engine) transferSigner() (core.HTTPTransferSigner, bool) {
	signer, ok := e.opts.Attester.(core.HTTPTransferSigner)
	return signer, ok
}
func (e *Engine) transferTools() []json.RawMessage {
	if _, ok := e.transferSigner(); !ok {
		return nil
	}
	empty := json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
	signing := json.RawMessage(`{"type":"object","properties":{"server":{"type":"string"},"method":{"type":"string","enum":["GET","PUT","POST"]},"path_query":{"type":"string"},"content_type":{"type":"string"},"body_sha256":{"type":"string","minLength":43,"maxLength":43},"idempotency_key":{"type":"string","minLength":1,"maxLength":256}},"required":["server","method","path_query","content_type","body_sha256"],"additionalProperties":false}`)
	return []json.RawMessage{
		wire.Marshal(map[string]any{"name": fileServicesTool, "description": "List only your assigned, enabled Nebartva file-transfer services in the current profile. No management grant is needed. Returns no credentials.", "inputSchema": empty, "annotations": map[string]bool{"readOnlyHint": true}}),
		wire.Marshal(map[string]any{"name": signHTTPTool, "description": "Obtain a sensitive 30-second Nebartva attestation bound to one exact HTTP file-transfer or companion CLI request and its canonical base64url SHA-256. No bytes pass through Ilekun. Only assigned registrations with explicit http_transfers or http_requests policy are eligible; domain grants remain checked by the resource service. Never publish or log the returned attestation.", "inputSchema": signing, "annotations": map[string]bool{"readOnlyHint": false, "openWorldHint": false}}),
	}
}

func transferToolResult(value any) json.RawMessage {
	encoded := wire.Marshal(value)
	return wire.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "structuredContent": encoded})
}
func transferToolFailure(message string) (json.RawMessage, *wire.Error) {
	return wire.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": message}}}), nil
}

// currentTransferPrincipal rechecks token validity without consuming an agent's
// already-authenticated attestation again. Both protocol eras authenticate every
// inbound request before routing here; profiles and assignments are reread.
func (rc *reqCtx) currentTransferPrincipal() error {
	if rc.p.Kind != core.PrincipalToken && rc.p.Kind != core.PrincipalAgent {
		return core.ErrUnauthenticated
	}
	if rc.p.Kind == core.PrincipalToken {
		latest, _, err := rc.e.opts.Auth.Authenticate(rc.ctx, rc.r, rc.in.Body, nil)
		if err != nil {
			return err
		}
		latest.Principal.Profile = rc.p.Profile
		if latest.Principal != rc.p {
			return core.ErrUnauthenticated
		}
	}
	if rc.p.Profile != "" {
		exists, err := rc.e.opts.Catalog.HasProfile(rc.ctx, rc.p.ID, rc.p.Profile)
		if err != nil {
			return err
		}
		if !exists {
			return core.ErrUnauthenticated
		}
	}
	return nil
}

func eligibleTransfers(s core.Server) bool {
	return s.Enabled && s.Kind == core.KindNebartva && s.Transport == core.TransportHTTP && s.NebartvaService != "" && s.HTTPTransfers.Enabled && filetransfers.ValidateOrigin(s.HTTPTransfers.Origin) == nil && (s.HTTPTransfers.Access == "read" || s.HTTPTransfers.Access == "read_write")
}

func (rc *reqCtx) transferTool() (json.RawMessage, *wire.Error) {
	signer, ok := rc.e.transferSigner()
	if !ok {
		return nil, errUnknown("tool", rc.params.String("name"))
	}
	if err := rc.currentTransferPrincipal(); err != nil {
		return transferToolFailure("File-transfer access is unavailable for this caller.")
	}
	if rc.params.String("name") == fileServicesTool {
		var empty struct{}
		if filetransfers.DecodeStrict(rc.params["arguments"], &empty) != nil {
			return transferToolFailure("file_services requires an empty object.")
		}
		return rc.fileServices()
	}
	raw := rc.params["arguments"]
	var input filetransfers.SignRequest
	if filetransfers.DecodeStrict(raw, &input) != nil || input.Server == "" || filetransfers.ValidateDigest(input.BodySHA256) != nil {
		return transferToolFailure("Invalid file-transfer signing request.")
	}
	servers, err := rc.e.opts.Catalog.ServersFor(rc.ctx, rc.p)
	if err != nil {
		return transferToolFailure("File-transfer catalog unavailable.")
	}
	var selected core.Server
	for _, server := range servers {
		if server.Alias == input.Server {
			selected = server
			break
		}
	}
	origin := ""
	if eligibleTransfers(selected) && filetransfers.ValidateWire("sign-request", raw) == nil && input.Validate(selected.HTTPTransfers.Access) == nil {
		origin = selected.HTTPTransfers.Origin
	}
	if origin == "" && input.ContentType == "application/json" && len(input.IdempotencyKey) > 0 && len(input.IdempotencyKey) <= 256 && !strings.ContainsAny(input.IdempotencyKey, "\r\n") && core.ValidHTTPRoute(input.Method+" "+input.PathQuery) {
		// Companion CLI requests: the routes the server itself advertises
		// on the caller's connection.
		if ad, ok := rc.callerCompanion(selected); ok && ad.Allows(input.Method, input.PathQuery) {
			origin = ad.Origin
		}
	}
	if origin == "" {
		return transferToolFailure("File-transfer request is not permitted by this registration and assignment.")
	}
	token, expires, err := signer.SignHTTPTransfer(rc.ctx, rc.in, selected.NebartvaService, input.Method, input.PathQuery, input.ContentType, input.BodySHA256, input.IdempotencyKey)
	if err != nil {
		// Errors from signers must not disclose the attestation or input.
		return transferToolFailure("File-transfer signing unavailable.")
	}
	response := filetransfers.SignResponse{URL: origin + input.PathQuery, HeaderName: "Nebartva-Request", Attestation: token, ExpiresAt: expires}
	return transferToolResult(response), nil
}

func (rc *reqCtx) fileServices() (json.RawMessage, *wire.Error) {
	servers, err := rc.e.opts.Catalog.ServersFor(rc.ctx, rc.p)
	if err != nil {
		return transferToolFailure("File-transfer catalog unavailable.")
	}
	result := filetransfers.FileServices{Services: []filetransfers.FileService{}, Unavailable: []string{}}
	ctx, cancel := context.WithTimeout(rc.ctx, listTimeout)
	defer cancel()
	var group sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 8)
	for _, server := range servers {
		if !eligibleTransfers(server) {
			continue
		}
		group.Add(1)
		go func(server core.Server) {
			defer group.Done()
			unavailable := func() { mu.Lock(); result.Unavailable = append(result.Unavailable, server.Alias); mu.Unlock() }
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				unavailable()
				return
			}
			c, err := rc.e.conn(ctx, server, rc.p.ID, rc.p.Profile)
			if err != nil {
				unavailable()
				return
			}
			if _, _, err = c.list(ctx, "tools/list", rc.callOptions(c), false); err != nil {
				unavailable()
				return
			}
			_, _, caps := c.client.Info()
			capability, err := filetransfers.ParseCapability(caps.Obj("extensions")[filetransfers.ExtensionID])
			if err != nil {
				unavailable()
				return
			}
			if server.HTTPTransfers.Access == "read" {
				capability.Upload = false
				capability.Tools.PrepareUpload = ""
			}
			capability.Tools.Status = rc.e.names.expose(server.Alias, capability.Tools.Status)
			capability.Tools.Release = rc.e.names.expose(server.Alias, capability.Tools.Release)
			if capability.Tools.PrepareUpload != "" {
				capability.Tools.PrepareUpload = rc.e.names.expose(server.Alias, capability.Tools.PrepareUpload)
			}
			service := filetransfers.FileService{Server: server.Alias, ServiceID: server.NebartvaService, Origin: server.HTTPTransfers.Origin, Access: server.HTTPTransfers.Access, Capabilities: capability}
			mu.Lock()
			result.Services = append(result.Services, service)
			mu.Unlock()
		}(server)
	}
	group.Wait()
	// Changes during discovery cannot leak a removed assignment or profile.
	if err := rc.currentTransferPrincipal(); err != nil {
		return transferToolFailure("File-transfer access changed during discovery.")
	}
	current, err := rc.e.opts.Catalog.ServersFor(rc.ctx, rc.p)
	if err != nil {
		return transferToolFailure("File-transfer catalog unavailable.")
	}
	allowed := map[string]core.Server{}
	for _, server := range current {
		if eligibleTransfers(server) {
			allowed[server.Alias] = server
		}
	}
	filtered := result.Services[:0]
	for _, service := range result.Services {
		latest, ok := allowed[service.Server]
		if ok && latest.HTTPTransfers.Origin == service.Origin && latest.HTTPTransfers.Access == service.Access && latest.NebartvaService == service.ServiceID {
			filtered = append(filtered, service)
		}
	}
	result.Services = filtered
	unavailable := result.Unavailable[:0]
	for _, alias := range result.Unavailable {
		if _, ok := allowed[alias]; ok {
			unavailable = append(unavailable, alias)
		}
	}
	result.Unavailable = unavailable
	sort.Slice(result.Services, func(i, j int) bool { return result.Services[i].Server < result.Services[j].Server })
	sort.Strings(result.Unavailable)
	return transferToolResult(result), nil
}
