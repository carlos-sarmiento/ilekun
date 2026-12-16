# Browser Tests

Playwright tests of the operator UI in Chromium. `run.sh` starts Ilekun
behind `proxy.py`, which stands in for the reverse proxy, auth gateway and identity provider by
setting the verified human headers (`X-Auth-*`, in the `admins` group), plus
HTTP fixture servers: an open one, and three
Nebartva-aware ones that answer 401 without an attestation: `almanac` lists
its tools to Ilekun's discovery identity `ilekun.gateway`, `locker` answers
403 to listing (a grant is needed), and `sealed` refuses Ilekun's identity
itself. A small MCP client in the tests plays a token principal, so health,
tool listings and activity come from real traffic.

The tests drive every page and form with real clicks: servers of each kind
and transport and their health (healthy, needs grant, reachable, down, not
checked), the sortable server table (with and without JavaScript, and by
keyboard), the definition form's fields per kind and transport, credentials
on the server page, tool listings including a Nebartva-kind server's listed
by Ilekun as `ilekun.gateway` and a `granted` server's, whose tools need the
grant their `readOnlyHint` says unless assigned another (a grant of the
server's own is added, assigned a tool and removed), principals and tokens (the reserved name
`gateway`), agents read from Nebartva (served by `fake_nebartva.py`),
profiles (added, updated, removed, their URLs copied), the assignment
matrix with a column per profile grouped with its principal (with and
without JavaScript, and by touch on a phone) and its locked
`nebartva` row (ticked for every identity, not clickable, toggles for it
refused, filtered with its columns), a token client on a
profile's URL, activity and its filters, and status. They take
full-page screenshots at 1280 and 390 pixels wide and check that no page
scrolls sideways. Any console error, uncaught exception, CSP violation or
unexpected 4xx/5xx fails the run.

```sh
e2e/browser/run.sh
ILEKUN_IMAGE=ilekun:local e2e/browser/run.sh
```

The second form tests a container image the way production runs one. The
script neither builds nor pulls it: `ILEKUN_IMAGE` must name an image that is
already present locally. Set
`SCREENSHOT_DIR` to keep the screenshots and `KEEP=1` to keep the work
directory. Requires `go`, `uv`, `python3` and, for the image, `docker`;
Playwright's Chromium is installed on first use.
