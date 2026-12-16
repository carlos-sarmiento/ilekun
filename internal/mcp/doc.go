// Package mcp is Ilekun's MCP engine: the /mcp endpoint for clients of both
// protocol eras, and the upstream connections behind it.
//
// The engine routes JSON-RPC itself on raw messages (package wire), so
// unknown fields, _meta keys and extension methods pass through. Package
// upstream is the client toward upstream servers over HTTP and stdio.
//
// Each inbound HTTP request is authenticated exactly once. The engine
// parses the body only far enough to compute the Nebartva capability a
// granted-kind server or a built-in needs, then calls Authenticate with it,
// then checks assignment and the decision.
//
// On a granted-kind server every request that reads or changes upstream
// state is checked: tools/call by the tool's readOnlyHint, prompts/get,
// resources/read, resources/directory/read, skills/get, completion/complete
// and tasks/get need read, tasks/update and tasks/cancel need write. Listing
// and subscriptions need assignment only.
//
// Upstream HTTP redirects are never followed, so a server's credential
// headers go only to its configured URL. Errors returned to agents name the
// server's alias, never its URL, whose query may hold a secret.
//
// # Known limitations
//
//   - Background traffic toward a Nebartva-kind upstream (its legacy GET
//     stream, its modern listen stream, periodic relists and reconnects) is
//     signed with the principal's most recent inbound request, and only
//     while that is younger than 50 seconds, because attestations live at
//     most 60 seconds. Without a fresh one the background work waits, so
//     list changes and resource updates from such an upstream are relayed
//     only around the principal's own requests. The stream resumes after
//     the principal's next call.
//   - stdio, and a legacy upstream's GET stream, carry no per-request
//     channel. A server-to-client request (elicitation, sampling) or log
//     message arriving there is tied to a call only when exactly one call
//     is in flight on that connection; otherwise elicitation is declined
//     and other requests refused. Log messages that belong to no call are
//     relayed only for per-principal connections.
//   - Roots are not declared to upstreams: connections are shared between
//     clients, so an upstream's roots/list could not be answered for the
//     right one. notifications/roots/list_changed from clients is dropped.
//   - Legacy resources/subscribe subscriptions and held legacy calls live in
//     memory and do not survive a restart; sessions do.
//   - Incoming Mcp-Param-* headers are forwarded, not validated against the
//     tool schema; toward modern upstreams Ilekun computes them from the
//     upstream tool's x-mcp-header annotations.
//   - Resource subscriptions on granted-kind servers need no grant (they
//     reveal only URIs and change events, like listing).
package mcp
