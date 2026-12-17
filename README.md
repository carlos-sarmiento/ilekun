# Ilekun

Ilekun is an MCP gateway. Each agent or MCP client is configured with one
endpoint, Ilekun's `/mcp`, and sees the upstream MCP servers an operator
has assigned to it. Assignments change live: clients are told when their
tool, prompt and resource lists change, without reconfiguring anything.

Ilekun works on its own with bearer tokens, and pairs with
[Nebartva](https://github.com/carlos-sarmiento/nebartva), an authority for
agent identities and grants. With Nebartva, agents authenticate with signed
requests instead of tokens, sensitive servers need a grant a human approves,
and bearer-token clients such as Claude Code and Codex reach the same grant
system through Ilekun.

> **Status.** Ilekun is built for one personal deployment and published as
> source. There are no released packages or prebuilt images, and no
> compatibility promises between versions. Build it from this repository.

```mermaid
flowchart LR
  subgraph clients["MCP clients"]
    tok["Token clients<br/>(Claude Code, Codex)"]
    agent["Agents with a<br/>Nebartva identity"]
  end
  op["Operator (browser)"] --> proxy
  tok -->|"Bearer ilk_…"| proxy["Reverse proxy<br/>(forward auth for the UI)"]
  agent -->|"signed request"| proxy
  proxy --> ilekun["Ilekun<br/>/mcp · UI"]
  ilekun -->|"open / granted<br/>(stored credentials)"| up1["HTTP MCP servers"]
  ilekun -->|"relayed attestation"| up2["Nebartva-aware<br/>MCP servers"]
  ilekun -->|"stdin/stdout"| up3["stdio MCP servers"]
  ilekun <-.->|"verify, authorize"| nb["Nebartva<br/>(optional)"]
```

## Features

- **One endpoint, per-principal catalogs.** Every upstream name is prefixed
  with its server's alias (`docs__search`, `docs+file://…`,
  `skill://docs/…`) and merged into one list per principal.
- **Profiles.** `/mcp/p/<profile>` gives one principal a second catalog, for
  example for scheduled or webhook-started sessions.
- **Both protocol eras on one endpoint.** MCP 2026-07-28 (stateless, with
  `subscriptions/listen`) and 2025-11-25, 2025-06-18 and 2025-03-26 (sessions),
  toward clients and upstreams, including Tasks, Skills, elicitation,
  subscriptions, completions and logging.
- **Three server kinds.** `open` (assignment is access), `granted` (each call
  also needs a Nebartva grant: read or write by the tool's `readOnlyHint`, or
  per-tool grants the operator defines) and
  `nebartva` (the upstream authorizes each call from an attestation Ilekun
  forwards).
- **HTTP and stdio upstreams**, with encrypted, write-only credentials and
  shared, per-principal or per-profile connections. See the stdio
  [known limitation](docs/stdio-isolation.md).
- **Operator UI.** Servers with health checks, principals and tokens,
  profiles, an assignment matrix and an activity log, served as plain HTML.
- **Management over MCP.** With Nebartva, a principal can install, change and
  assign servers through the built-in `ilekun` server, each change under its
  own approved grant.
- **One binary, one SQLite file.** No other database or queue.

## What works without Nebartva

The `nebartva` configuration section is optional. Without it, Ilekun runs
bearer-only: token principals created in the UI can use the `open` servers
they are assigned, and the whole operator UI works. Agent attestations are
rejected, and `granted` servers, `nebartva` servers, the management tools and
temporary access fail closed. The quick start uses this mode.

## Try it

Follow [`examples/quickstart/`](examples/quickstart/README.md) to run Ilekun
with Docker Compose, put a small MCP server behind it and call it with
`curl`.

## Documentation

- [Design](docs/design.md): principals, catalogs, the MCP surface,
  authorization, storage.
- [Operations](docs/operations.md): configuration, the reverse proxy
  contract, the container, clients, profiles and managing servers.
- [Stdio isolation](docs/stdio-isolation.md): why stdio servers must be
  trusted like Ilekun itself, and the proposed fix.
- [`contracts/ilekun-config.example.yaml`](contracts/ilekun-config.example.yaml):
  every configuration field.
- [Security policy](SECURITY.md): reporting vulnerabilities and deployment
  assumptions.

## Build and test

Needs Go (see `go.mod`) and, for the image, Docker.

```sh
make check   # gofmt, vet, tests, race tests
make build   # bin/ilekun
make image   # ilekun:local
```

## License

Ilekun is licensed under the GNU Affero General Public License v3.0 or later
(AGPL-3.0-or-later); see [LICENSE](LICENSE).

See SECURITY.md for how to report a vulnerability.
