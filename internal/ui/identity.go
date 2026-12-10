package ui

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/carlos-sarmiento/ilekun/internal/config"
)

// Limits on the auth gateway's group and name headers.
const (
	maxGroupsHeaderBytes = 4096
	maxNameBytes         = 256
)

// machineCredentialHeaders never accompany a browser identity: the gateway
// asserts no human for a request carrying one, so their presence means the
// request is not a browser session.
var machineCredentialHeaders = []string{"Authorization", "Agent-Session", "Nebartva-Request"}

// operatorIdentity is a verified human admitted to the UI.
type operatorIdentity struct {
	subject string
	// session is the gateway's opaque X-Auth-Session identifier; CSRF
	// tokens are bound to it.
	session string
	// name is the decoded X-Auth-Name, or "" when absent or unusable.
	name   string
	groups []string
}

// principal is the stable audit identity.
func (o operatorIdentity) principal() string { return "human:" + o.subject }

// display is the gateway's display name, or a short subject-derived label.
func (o operatorIdentity) display() string {
	if o.name != "" {
		return o.name
	}
	short := o.subject
	if len(short) > 8 {
		short = short[:8]
	}
	return "human:" + short
}

type operatorKey struct{}

func withOperator(ctx context.Context, op operatorIdentity) context.Context {
	return context.WithValue(ctx, operatorKey{}, op)
}

func operatorOf(r *http.Request) operatorIdentity {
	op, _ := r.Context().Value(operatorKey{}).(operatorIdentity)
	return op
}

// singleIdentityHeader returns the header's only value, or "" when it is
// absent, repeated, empty, oversized, or not plain printable ASCII.
func singleIdentityHeader(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 || !config.ValidIdentityValue(values[0]) {
		return ""
	}
	return values[0]
}

// parseGroups reads the one X-Auth-Groups header: comma-separated names,
// possibly none, split without trimming. ok is false when the header is
// missing, repeated, or malformed (an empty or ill-formed entry, a repeated
// name, more than 32 names), which breaks the gateway contract.
func parseGroups(h http.Header) (groups []string, ok bool) {
	values := h.Values("X-Auth-Groups")
	if len(values) != 1 || len(values[0]) > maxGroupsHeaderBytes {
		return nil, false
	}
	if values[0] == "" {
		return []string{}, true
	}
	groups = strings.Split(values[0], ",")
	if len(groups) > config.MaxAllowedGroups {
		return nil, false
	}
	for i, g := range groups {
		if !config.ValidGroupName(g) || slices.Contains(groups[:i], g) {
			return nil, false
		}
	}
	return groups, true
}

// decodeDisplayName strictly percent-decodes X-Auth-Name ("+" is not a
// space). It returns "" for a repeated, oversized, badly escaped, non-UTF-8
// or control-character name, which is then treated as absent.
func decodeDisplayName(h http.Header) string {
	values := h.Values("X-Auth-Name")
	if len(values) != 1 {
		return ""
	}
	raw := values[0]
	if len(raw) > maxNameBytes || !config.ValidIdentityValue(raw) {
		return ""
	}
	name, err := url.PathUnescape(raw)
	if err != nil || name == "" || !utf8.ValidString(name) || name != strings.TrimSpace(name) {
		return ""
	}
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return ""
	}
	return name
}

// trustedPeer reports whether the actual socket peer is a configured proxy.
// RemoteAddr is never rewritten from forwarded headers.
func (u *UI) trustedPeer(r *http.Request) bool {
	addrPort, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && slices.Contains(u.proxies, addrPort.Addr().Unmap())
}

// operator applies the operator UI's trust boundary. It returns the verified
// operator and 0, or the status to answer: 401 when the request breaks the
// gateway identity contract (including a missing, repeated or malformed
// X-Auth-Groups), 403 when a well-formed group list has no allowed group.
func (u *UI) operator(r *http.Request) (operatorIdentity, int) {
	b := u.cfg.Browser
	// The request Host is not a trust check: behind the reverse proxy the exact
	// socket peer is the boundary, so an alias Host is fine.
	if !u.trustedPeer(r) {
		return operatorIdentity{}, http.StatusUnauthorized
	}
	for _, name := range machineCredentialHeaders {
		if len(r.Header.Values(name)) > 0 {
			return operatorIdentity{}, http.StatusUnauthorized
		}
	}
	if singleIdentityHeader(r.Header, "X-Auth-Kind") != "human" || singleIdentityHeader(r.Header, "X-Auth-Issuer") != b.Issuer {
		return operatorIdentity{}, http.StatusUnauthorized
	}
	op := operatorIdentity{
		subject: singleIdentityHeader(r.Header, "X-Auth-Subject"),
		session: singleIdentityHeader(r.Header, "X-Auth-Session"),
	}
	if op.subject == "" || op.session == "" {
		return operatorIdentity{}, http.StatusUnauthorized
	}
	groups, ok := parseGroups(r.Header)
	if !ok {
		return operatorIdentity{}, http.StatusUnauthorized
	}
	if !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(u.allowedGroups, g) }) {
		// The subject is kept only so the refusal can be logged.
		return operatorIdentity{subject: op.subject}, http.StatusForbidden
	}
	op.groups = groups
	op.name = decodeDisplayName(r.Header)
	return op, 0
}
