# Ilekun

Ilekun is an MCP gateway. Agents configure one MCP endpoint and see the
upstream MCP servers assigned to them. Assignments change live, and clients
are notified when their tool, prompt and resource lists change. Bearer-token
clients such as Claude Code and Codex reach Nebartva grants through Ilekun.

Configuration is documented in
[`contracts/ilekun-config.example.yaml`](contracts/ilekun-config.example.yaml).

## Build and test

```sh
make check   # gofmt, vet, tests, race tests
make build   # bin/ilekun
make image   # ilekun:local
```

## License

Ilekun is licensed under the GNU Affero General Public License v3.0 or later
(AGPL-3.0-or-later); see [LICENSE](LICENSE).
