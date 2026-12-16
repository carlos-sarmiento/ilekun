package nebartva

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/carlos-sarmiento/nebartva/go/nebartvaresource"

	"github.com/carlos-sarmiento/ilekun/internal/core"
	"github.com/carlos-sarmiento/ilekun/internal/store"
)

const (
	maximumValidationBytes = 64 * 1024
	maximumAliasBytes      = 64

	// Built-in server aliases.
	managementAlias = "ilekun"
	grantToolsAlias = "nebartva"

	// manageMaxTTL bounds the management change grants, which
	// change who can reach a server or which account it uses.
	manageMaxTTL int64 = 24 * 60 * 60

	hour = int64(60 * 60)
)

// validationRequest is the body Nebartva POSTs to a service's validation
// callback.
type validationRequest struct {
	AgentID            string          `json:"agent_id"`
	SessionFingerprint string          `json:"session_fingerprint"`
	Type               string          `json:"type"`
	Payload            json.RawMessage `json:"payload"`
	Requested          option          `json:"requested"`
}

type option struct {
	Label      string `json:"label,omitempty"`
	Scope      string `json:"scope"`
	Standing   bool   `json:"standing"`
	TTLSeconds *int64 `json:"ttl_seconds,omitempty"`
}

type display struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

// validationResponse is the answer Nebartva strictly decodes.
type validationResponse struct {
	Valid            bool            `json:"valid"`
	RejectionCode    string          `json:"rejection_code,omitempty"`
	MaxTTLSeconds    int64           `json:"max_ttl_seconds,omitempty"`
	CanonicalType    string          `json:"canonical_type,omitempty"`
	CanonicalPayload json.RawMessage `json:"canonical_payload,omitempty"`
	AdditionalData   json.RawMessage `json:"additional_data,omitempty"`
	RequestedOption  *option         `json:"requested_option,omitempty"`
	ApprovalOptions  []option        `json:"approval_options,omitempty"`
	Display          *display        `json:"display,omitempty"`
}

// serverPayload is the ilekun.server payload.
type serverPayload struct {
	Server string `json:"server"`
	Access string `json:"access"`
}

// maximumURLBytes bounds the URL an install grant names, so it fits whole
// in the approver's summary.
const maximumURLBytes = 512

// target is the server a capability names, as shown to the approver.
type target struct {
	Alias       string `json:"server"`
	DisplayName string `json:"display_name"`
	Kind        string `json:"kind"`
	Enabled     bool   `json:"enabled"`
	// URL is the URL an install grant names.
	URL string `json:"url,omitempty"`
}

// rejection is a callback answer Nebartva turns into a grant request error.
type rejection struct {
	code   string
	maxTTL int64
}

// Directory is what the validation callback reads: servers, and the
// identities the identity change grants name.
type Directory interface {
	Server(ctx context.Context, alias string) (core.Server, bool, error)
	LookupIdentity(ctx context.Context, id string) (store.Identity, error)
}

// ValidationHandler serves POST /.well-known/nebartva/validate, Nebartva's
// capability validation callback for the ilekun service, through
// the shared resource package, which checks the callback token, strictly
// decodes the request and builds the answer. The policy accepts ilekun.server
// capabilities naming granted servers in cat, and the management
// capabilities for identity changes. Without callback credentials it answers 503.
func (c *Client) ValidationHandler(cat Directory) http.Handler {
	if c.resourceConfig == nil {
		return callbackNotConfigured()
	}
	return nebartvaresource.ValidationHandler(c.resourceConfig, func(ctx context.Context, request nebartvaresource.ValidationRequest) (nebartvaresource.ValidationResult, error) {
		response, err := c.validate(ctx, cat, validationRequest{
			AgentID:            request.AgentID,
			SessionFingerprint: request.SessionFingerprint,
			Type:               request.Type,
			Payload:            request.Payload,
			Requested:          option{Scope: request.Requested.Scope, Standing: request.Requested.Standing, TTLSeconds: request.Requested.TTLSeconds},
		})
		if err != nil {
			return nebartvaresource.ValidationResult{}, err
		}
		return validationResult(response), nil
	})
}

// validationResult converts the directory-driven answer to the package's
// result; the package echoes the requested option itself.
func validationResult(response validationResponse) nebartvaresource.ValidationResult {
	if !response.Valid {
		if response.RejectionCode == nebartvaresource.RejectTTLOutOfRange {
			return nebartvaresource.RejectTTL(response.MaxTTLSeconds)
		}
		return nebartvaresource.Reject(response.RejectionCode)
	}
	options := make([]nebartvaresource.ApprovalOption, 0, len(response.ApprovalOptions))
	for _, o := range response.ApprovalOptions {
		options = append(options, nebartvaresource.ApprovalOption{Label: o.Label, GrantOption: nebartvaresource.GrantOption{Scope: o.Scope, Standing: o.Standing, TTLSeconds: o.TTLSeconds}})
	}
	acceptance := nebartvaresource.Acceptance{CanonicalType: response.CanonicalType, CanonicalPayload: response.CanonicalPayload, ApprovalOptions: options}
	if response.AdditionalData != nil {
		acceptance.AdditionalData = response.AdditionalData
	}
	if response.Display != nil {
		acceptance.Display = nebartvaresource.Display{Title: bounded(response.Display.Title, maximumTitleBytes), Summary: bounded(response.Display.Summary, maximumSummaryBytes)}
	}
	return nebartvaresource.Accept(acceptance)
}

// validate decides one callback. A non-nil error means the catalog could
// not be read; every other problem is a rejection.
func (c *Client) validate(ctx context.Context, cat Directory, request validationRequest) (validationResponse, error) {
	// ilekun.gateway only discovers, so it never needs a grant.
	if !validAgentID(request.AgentID) || !validOption(request.Requested) || request.AgentID == c.GatewayPrincipal().ID {
		return reject(rejection{code: "request_invalid"}), nil
	}
	if request.Type == capabilityMCPAccess {
		return c.validateMCPAccess(ctx, cat, request)
	}
	issued := strings.HasPrefix(request.AgentID, c.cfg.AgentIDPrefix)
	var (
		canonical json.RawMessage
		about     any
		text      display
		maxTTL    int64
		standing  bool
	)
	switch request.Type {
	case capabilityServer:
		var payload serverPayload
		if decodeStrict(request.Payload, 4096, &payload) != nil || !validAlias(payload.Server) || payload.Access == "" {
			return reject(rejection{code: "capability_invalid"}), nil
		}
		server, found, err := cat.Server(ctx, payload.Server)
		if err != nil {
			return validationResponse{}, err
		}
		// Only granted servers check ilekun.server grants, and the access
		// is read, write or one of the server's named grants.
		if !found || server.Kind != core.KindGranted || !server.ToolGrants.Has(payload.Access) {
			return reject(rejection{code: "capability_invalid"}), nil
		}
		canonical = marshalPayload(serverPayload{Server: server.Alias, Access: payload.Access})
		described := describe(server)
		if named, ok := server.ToolGrants.Named(payload.Access); ok {
			all := server.ToolGrants.CoversUnassigned(named.Name)
			about = namedTarget{target: described, Grant: named.Name, Description: named.Description, Tools: server.ToolGrants.ToolsOf(named.Name), Unassigned: all}
			text = namedGrantDisplay(request.AgentID, described, named, server.ToolGrants.ToolsOf(named.Name), all)
		} else {
			about = described
			text = serverDisplay(request.AgentID, described, payload.Access)
		}
		standing = true
	case typeRead:
		var payload readPayload
		if decodeStrict(request.Payload, 4096, &payload) != nil || payload.Resource != readResource {
			return reject(rejection{code: "capability_invalid"}), nil
		}
		canonical = marshalPayload(payload)
		about = payload
		text = readDisplay(request.AgentID)
		standing = true
	case typeServerInstall, typeServerManage, typeProfileAssign, typeProfileCreate, typeProfileManage:
		answer, ok, err := validateManagement(ctx, cat, request.Type, request.Payload)
		if err != nil {
			return validationResponse{}, err
		}
		if !ok {
			return reject(rejection{code: "capability_invalid"}), nil
		}
		text = answer.display(request.AgentID)
		// The approver must see every target: a list too long to show
		// whole is refused, never cut short.
		if len(text.Title) > maximumTitleBytes || len(text.Summary) > maximumSummaryBytes {
			return reject(rejection{code: "capability_invalid"}), nil
		}
		canonical = answer.canonical
		about = answer.details
		maxTTL = manageMaxTTL
	default:
		return reject(rejection{code: "capability_invalid"}), nil
	}
	requested := request.Requested
	switch {
	case issued && requested.Scope != "agent":
		// A token principal's session is its token, so its grants are agent
		// scoped.
		return reject(rejection{code: "scope_unsupported"}), nil
	case requested.Standing && !standing:
		return reject(rejection{code: "standing_unsupported"}), nil
	case maxTTL > 0 && requested.TTLSeconds != nil && *requested.TTLSeconds > maxTTL:
		return reject(rejection{code: "ttl_out_of_range", maxTTL: maxTTL}), nil
	}
	requested.Label = ""
	return validationResponse{
		Valid:            true,
		CanonicalType:    request.Type,
		CanonicalPayload: canonical,
		AdditionalData:   marshalPayload(about),
		RequestedOption:  &requested,
		ApprovalOptions:  alternatives(requested, issued, standing),
		Display:          &text,
	}, nil
}

// alternatives are the other choices offered to the approver: session and
// agent scope for agents, agent scope only for token principals, never a
// duplicate of the requested option.
func alternatives(requested option, issued, standing bool) []option {
	one, eight := hour, 8*hour
	candidates := []option{
		{Label: "This session, 1 hour", Scope: "session", TTLSeconds: &one},
		{Label: "This session, 8 hours", Scope: "session", TTLSeconds: &eight},
		{Label: "Agent, 1 hour", Scope: "agent", TTLSeconds: &one},
		{Label: "Agent, 8 hours", Scope: "agent", TTLSeconds: &eight},
	}
	if standing {
		candidates = append(candidates, option{Label: "Agent, standing", Scope: "agent", Standing: true})
	}
	var options []option
	for _, candidate := range candidates {
		if (issued && candidate.Scope != "agent") || optionKey(candidate) == optionKey(requested) {
			continue
		}
		options = append(options, candidate)
	}
	return options
}

func optionKey(o option) string {
	ttl := ""
	if o.TTLSeconds != nil {
		ttl = fmt.Sprint(*o.TTLSeconds)
	}
	return fmt.Sprintf("%s|%t|%s", o.Scope, o.Standing, ttl)
}

// validOption mirrors Nebartva's Option.Validate.
func validOption(o option) bool {
	if o.Scope != "session" && o.Scope != "agent" {
		return false
	}
	if o.Standing {
		return o.TTLSeconds == nil && o.Scope == "agent"
	}
	return o.TTLSeconds != nil && *o.TTLSeconds > 0 && *o.TTLSeconds <= 365*24*hour
}

func validAgentID(id string) bool {
	if idPattern.MatchString(id) {
		return true
	}
	prefix, suffix, ok := strings.Cut(id, ".")
	return ok && idPattern.MatchString(prefix) && suffixPattern.MatchString(suffix)
}

// validUpstreamURL accepts the URLs the store accepts for HTTP servers,
// exactly as given: a payload naming a URL with surrounding space could never
// match the trimmed URL a call names.
func validUpstreamURL(raw string) bool {
	return len(raw) <= maximumURLBytes && raw == strings.TrimSpace(raw) && utf8.ValidString(raw) && store.CheckUpstreamURL(raw) == nil
}

func validAlias(alias string) bool {
	if alias == "" || len(alias) > maximumAliasBytes || !utf8.ValidString(alias) {
		return false
	}
	for _, character := range alias {
		if character <= ' ' || character == 0x7f {
			return false
		}
	}
	return true
}

func describe(server core.Server) target {
	name := server.DisplayName
	if name == "" {
		name = server.Alias
	}
	return target{Alias: server.Alias, DisplayName: name, Kind: string(server.Kind), Enabled: server.Enabled}
}

// namedTarget is the additional data of a named grant: the server, the
// grant, and the tools it covers when the grant is asked for.
type namedTarget struct {
	target
	Grant       string   `json:"grant"`
	Description string   `json:"grant_description"`
	Tools       []string `json:"tools"`
	// Unassigned is true when the grant also covers every tool the
	// operator hasn't assigned.
	Unassigned bool `json:"covers_unassigned_tools"`
}

// namedGrantDisplay describes a named grant: the operator's description
// and the tools it covers, which neither read nor write grants reach.
func namedGrantDisplay(agentID string, about target, grant core.NamedGrant, tools []string, unassigned bool) display {
	summary := func(covers string) string {
		if unassigned {
			covers = "every tool the operator hasn't assigned another grant, and " + covers
		}
		return fmt.Sprintf("Lets %s call the tools of the Ilekun server %q (%s) that need its %q grant: %s. %s Read and write grants don't cover these tools.",
			agentID, about.Alias, about.DisplayName, grant.Name, covers, grant.Description)
	}
	text := summary("no tools yet")
	if unassigned && len(tools) == 0 {
		text = summary("no others")
	}
	if len(tools) > 0 {
		text = summary(strings.Join(tools, ", "))
		// The additional data always lists every tool; a list too long for
		// the summary is counted there instead of cut short.
		if len(text) > maximumSummaryBytes {
			text = summary(fmt.Sprintf("%d tools, listed in the details", len(tools)))
		}
	}
	return display{
		Title:   bounded(fmt.Sprintf("%s: %q grant through Ilekun", about.DisplayName, grant.Name), maximumTitleBytes),
		Summary: bounded(text, maximumSummaryBytes),
	}
}

func serverDisplay(agentID string, about target, access string) display {
	if access == "read" {
		return display{
			Title: fmt.Sprintf("Read %s through Ilekun", about.DisplayName),
			Summary: fmt.Sprintf("Lets %s use the Ilekun server %q (%s) for reading: the tools that need its read grant, prompts, resources and completions. Tools that can change data stay denied.",
				agentID, about.Alias, about.DisplayName),
		}
	}
	return display{
		Title: fmt.Sprintf("Read and write %s through Ilekun", about.DisplayName),
		Summary: fmt.Sprintf("Lets %s call the tools of the Ilekun server %q (%s) that need its write grant, including tools that create, change or delete data. Tools that need its read grant, its prompts, resources and completions, and tools with a named grant of their own need their own grants.",
			agentID, about.Alias, about.DisplayName),
	}
}

func reject(r rejection) validationResponse {
	return validationResponse{Valid: false, RejectionCode: r.code, MaxTTLSeconds: r.maxTTL}
}

// bounded shortens s to at most limit bytes on a rune boundary.
func bounded(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func writeCallbackError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"code": code}})
}
