# Security policy

## Supported versions

Only the `main` branch is supported. There are no release branches or
published packages; a fix lands on `main`.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting on
[github.com/carlos-sarmiento/ilekun](https://github.com/carlos-sarmiento/ilekun/security/advisories/new).
Do not open a public issue for a security problem. Include the version or
commit, the configuration that matters (with secrets removed), and the
steps or requests that reproduce it.

## Scope

Reports are most useful for:

- authentication: reaching `/mcp` without a valid bearer token or
  attestation, using a revoked or disabled token principal, or one principal
  acting as another;
- authorization: calling a server that is not in the caller's catalog or
  profile, a `granted` server call allowed without a covering grant, or a
  management tool acting on a target its grant does not name;
- the operator UI: reaching it without the gateway identity headers from a
  trusted proxy, CSRF, or cross-origin writes;
- secrets: a stored credential, bearer token, key or sealed request state
  leaking through a response, log, error or the UI;
- protocol handling: one principal's session, task, subscription or held
  call reachable by another, or name rewriting that routes a call to the
  wrong server;
- the discovery identity `ilekun.gateway` sending anything other than
  discovery traffic.

Out of scope: problems in upstream MCP servers themselves, and anything that
needs one of the deployment assumptions below to be broken.

## Deployment assumptions

Ilekun's security depends on how it is deployed:

- **A reverse proxy runs forward authentication for the UI.** Ilekun has no
  login of its own: it trusts `X-Auth-*` identity headers from the proxy.
  The proxy must send only `/mcp`, `/mcp/p/*`, `/healthz` and the two
  Nebartva callback paths past forward authentication, and must strip every
  client-sent `X-Auth-*` header on every route, including the ones it
  doesn't authenticate.
- **`browser.trusted_proxy_ips` lists exactly the proxy's addresses.** Ilekun
  compares the socket peer address, never forwarded headers. Any other host
  that can connect to Ilekun from a listed address can claim an operator
  identity. Keep Ilekun's port reachable only from the proxy.
- **Stdio servers run as Ilekun's user.** A stdio MCP server is a child
  process in Ilekun's container and can read Ilekun's data directory,
  including its signing and credential keys. Install only stdio servers you
  trust as much as Ilekun; see [docs/stdio-isolation.md](docs/stdio-isolation.md).
  This is a known limitation, not a vulnerability.
- **Upstream URLs are not secret.** Holders of the `ilekun.read` management
  grant, and operators, see every server's URL in full, query string
  included. Put upstream secrets in credentials, which are sent as headers
  (or stdio environment variables), are encrypted at rest and are never
  shown again; never put them in the URL.
- **The data directory is sensitive.** It holds the database, the credential
  key and the signing key. Back it up and protect it like any other secret
  store.
- **Without Nebartva**, only token principals and `open` servers work; all
  grant-dependent features fail closed.
