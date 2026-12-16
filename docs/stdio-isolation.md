# Known Limitation: Stdio Servers Are Not Isolated

Status: known limitation. The fix below is a proposal and is not built.

## The problem

Ilekun starts a stdio MCP server as its own child process
(`internal/mcp/upstream/stdio.go`), in Ilekun's container and as Ilekun's
user. The child gets a filtered environment and its own working directory,
but nothing stops it from reading Ilekun's data directory, including:

- `signing.key`, so it could sign relayed attestations as Ilekun and reach
  any Nebartva service as any agent that has called Ilekun recently;
- `credentials.key`, so it could decrypt every stored upstream credential;
- `ilekun.db`, with every server definition, the encrypted credentials and
  token hashes.

It also shares Ilekun's network position, so it can reach whatever Ilekun
can.

So a stdio server today must be as trusted as Ilekun itself. Install only
stdio servers whose code you would trust with Ilekun's keys, and prefer
HTTP servers. That is also why:

- the management MCP tools install and reconfigure HTTP servers only: an
  agent with a grant must never be able to choose a command that runs inside
  Ilekun;
- stdio servers are installed and redefined only in the operator UI.

## Options

| Option                       | How                                                                                                                                                                         | Isolation                                                               | Cost                                                                   |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| A. Runner sidecar (proposed) | A second container with no access to Ilekun's data, driven over a Unix socket. Each server runs under its own UID with its own scratch directory and only its own credentials. | Keys out of reach; servers can't read each other's environment or files | One more container and a small runner; it needs only `SETUID`/`SETGID` |
| B. One container per server  | Ilekun creates a container per stdio server.                                                                                                                                 | Strongest                                                               | Ilekun would need the Docker socket, which is root on the host         |
| C. Sandbox inside Ilekun     | bubblewrap or user namespaces in Ilekun's container.                                                                                                                         | Good                                                                    | Needs a looser seccomp profile on Ilekun itself                        |
| D. No stdio in Ilekun        | Wrap each stdio server as its own HTTP service and install it as HTTP.                                                                                                       | Strongest, per service                                                  | One deployment per server                                              |

Option D works today: run the stdio server behind any stdio-to-HTTP MCP
bridge in its own container, serve it over HTTPS (Ilekun accepts plain HTTP
only for loopback hosts), and install it in Ilekun as an HTTP server.

## Proposed design (option A)

- **Runner.** A small Go binary in the Ilekun image, run as a second
  container from the same image with a different entry point. It mounts only
  its own socket directory and a scratch volume, never Ilekun's data
  directory. Read-only root, all capabilities dropped except `SETUID` and
  `SETGID`, `no-new-privileges`.
- **Protocol.** Ilekun connects to a Unix socket shared through a volume
  that only the two containers mount. One connection per stdio process:
  Ilekun sends the command, arguments and environment (credentials
  included), then the connection carries the process's stdin and stdout.
  Closing it kills the process group.
- **Per-server identity.** The runner gives each server a UID from a fixed
  range, stable per server alias, so one server can't read another's
  `/proc/<pid>/environ` or files. Each gets its own scratch directory, owned
  by that UID and removed when the server is removed.
- **Network.** The runner sits on its own network with internet egress and
  no route to internal services, so a stdio server can't reach them
  directly.
- **Ilekun side.** `upstream/stdio.go` starts processes through the runner
  instead of `exec.Command`. Nothing above it changes: pooling, isolation per
  principal, health and listing stay as they are.

## What it unlocks

Once stdio servers run in the runner, the management MCP tools can install
and reconfigure them. Their grant payload would name the exact command and
arguments, as install grants name the URL for HTTP servers.

## Tests it needs

- A stdio server in the runner can't read Ilekun's keys or another stdio
  server's environment or scratch files.
- It can't reach an internal service directly.
- Killing Ilekun or closing a connection ends the process group.
- The existing stdio end-to-end scenarios pass with the runner in between.
