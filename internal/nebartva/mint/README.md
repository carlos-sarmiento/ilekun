# nebartvamint

Package `nebartvamint` mints the compact Ed25519 JWS tokens that Nebartva
verifies for principal issuers, request signers, and relays. It uses only the
Go standard library, so a caller such as Ilekun can import it or copy it.

`testdata/vectors.json` holds fixed test vectors: seeds, public keys, key IDs,
the exact signed claims, and the resulting tokens. Nebartva's
`internal/authority` tests verify every vector with the real verifiers, so a
token minted here is a token Nebartva accepts. The vector keys are synthetic.
Never use them outside tests.

## Encoding rules

Every token is `base64url(header) "." base64url(payload) "." base64url(sig)`,
unpadded. The signature is Ed25519 over the first two segments as ASCII.

The payload is exactly what Go's `encoding/json` produces for the claim
struct:

- Fields appear in the order listed below, not sorted.
- There is no whitespace.
- `<`, `>`, and `&` are escaped as `<`, `>`, and `&`.
- The keys of the `headers` map in a request binding are sorted.

Nebartva decodes the payload strictly, re-encodes it the same way, and
rejects any payload whose bytes differ. This is not the sorted-key canonical
JSON that Nebartva uses for capability payloads. Mint through this package's
types and do not build the JSON by hand.

Every typed token has the protected header
`{"alg":"EdDSA","kid":"<kid>","typ":"<typ>"}` in that order. `kid` is
`sha256:` followed by the unpadded base64url SHA-256 of the signing key's DER
SubjectPublicKeyInfo. Use `KeyID` to compute it. The legacy Agent-Session
token instead has the fixed header `{"alg":"EdDSA"}`.

## Agent IDs

An ordinary agent ID matches `^[a-z0-9][a-z0-9_-]{0,63}$`. A principal issuer
signs for agent IDs made of its configured `agent_id_prefix` and a suffix of
1 to 64 characters of `[a-z0-9-]`, for example `ilekun.clover-laptop`.

Such IDs are verified only against the issuer's keys and never against the
agent registry. Local and approval assertions for them must carry the
issuer's `runtime_id`.

## Tokens

Each section names the minting function and lists the payload fields in
encoding order.

### Local session

Mint it with `LocalSession`. The `typ` is `nebartva-local-session+jws`. This
token is only ever nested inside a request attestation as `assertion`.

| Field        | Value                                                           |
| ------------ | --------------------------------------------------------------- |
| `version`    | `nebartva.local-session.v1`                                     |
| `agent_id`   | The principal.                                                  |
| `session_id` | 1 to 512 bytes. Nebartva stores only a keyed fingerprint of it. |
| `runtime_id` | The issuer's `runtime_id` for issuer principals.                |
| `iat`        | Unix seconds.                                                   |
| `exp`        | Unix seconds, `iat < exp <= iat + 600`.                         |
| `aud`        | `nebartva-local-signer`                                         |

One optional field follows them:

| Field              | Value                                                                  |
| ------------------ | ---------------------------------------------------------------------- |
| `approval_channel` | The session's approval channel, as for the approval session. Optional. |

Only the authority's own MCP endpoint reads `approval_channel`, from a request
or relayed attestation whose `aud` is `nebartva` (`AuthorityServiceID`); its
`request_grant` routes the approval there. Omit it for a headless session.

### Approval session

Mint it with `ApprovalSession`. The `typ` is `nebartva-approval-session+jws`. It
is sent to the authority's grant endpoints in `Agent-Approval-Assertion`.

The fields are those of the local session, in the same order, with
`version` set to `nebartva.approval-session.v1` and `aud` set to
`nebartva-authority`. One optional field follows them:

| Field              | Value                                                               |
| ------------------ | ------------------------------------------------------------------- |
| `approval_channel` | `{"adapter":"operator","target":"ui"}` (`OperatorChannel`) or Ikat. |

Grant requests require `approval_channel`. The operator channel sends the
approval to the Nebartva operator UI only.

### Legacy Agent-Session

Mint it with `AgentSession`. The header is `{"alg":"EdDSA"}`. The token is sent
in `Agent-Session` to `list_services`, `grant_status`, `release_grant`, request
status, and grant release. It has no `kid`, so Nebartva tries every key of the
issuer.

| Field        | Value                                                |
| ------------ | ---------------------------------------------------- |
| `agent_id`   | The principal.                                       |
| `session_id` | 1 to 512 bytes.                                      |
| `iat`        | Unix seconds. The token is accepted for one hour.    |

### Request attestation

Mint it with `RequestAttestation`. The `typ` is
`nebartva-request-attestation+jws`. It is sent in the `Nebartva-Request` header
and is at most 16 KiB.

| Field       | Value                                                        |
| ----------- | ------------------------------------------------------------ |
| `version`   | `nebartva.request-attestation.v1`                            |
| `signer_id` | A request signer registered with Nebartva.                   |
| `assertion` | A local session token.                                       |
| `aud`       | The receiving service's ID, or `nebartva` for the authority. |
| `request`   | The request binding (below).                                 |
| `jti`       | 22 to 128 characters, unique per request (`NewJTI`).         |
| `iat`       | Unix seconds.                                                |
| `exp`       | Unix seconds, `iat < exp <= iat + 60`.                       |

The signer's registration must allow the assertion's runtime, the agent when
it lists agents. The audience is the destination's exact Nebartva service ID;
signers have no service allowlist.

### Relayed attestation

Mint it with `RelayedAttestation`. The `typ` is
`nebartva-relayed-attestation+jws`. It is sent in the `Nebartva-Request` header
and is at most 32 KiB.

| Field      | Value                                                           |
| ---------- | --------------------------------------------------------------- |
| `version`  | `nebartva.relayed-attestation.v1`                               |
| `relay_id` | A relay registered with Nebartva.                               |
| `aud`      | The upstream's service ID, or `nebartva`.                       |
| `inbound`  | The request attestation the relay received for its own service. |
| `request`  | The binding of the rewritten request sent upstream.             |
| `jti`      | 22 to 128 characters, unique per relayed request.               |
| `iat`      | Unix seconds, within the inbound attestation's validity.        |
| `exp`      | Unix seconds, `iat < exp <= iat + 60`.                          |

The inbound attestation's `aud` must equal the relay's registered signer ID.
The signer must be enabled with `allow_relay: true`.
Nebartva checks it, and its nested local session, as of the outer `iat`. The
outer `iat` therefore must satisfy
`inbound.iat - skew <= iat < inbound.exp`, and the local session must also
be valid at that instant. The upper bound is strict: an `iat` equal to
`inbound.exp` is rejected. The inbound token itself may have expired by the
time the upstream checks the relayed one. The inbound `jti` is not claimed
again, so one inbound request may produce several relayed requests.

Before minting, the relay's own service must have consumed the inbound
attestation with `/v1/request-authenticate` or an allowed
`/v1/request-authorize`; otherwise the upstream's check is denied with
`relay_inbound_unconsumed`. Relays and signers have no destination allowlist;
upstream operations still require the principal's grants.

To forward an authority tool such as `request_grant`, set `aud` to
`AuthorityServiceID` (`nebartva`), bind the request exactly as sent to the
authority's `POST /mcp`, and send the token there in `Nebartva-Request`. The
relay must be enabled with `allow_relay: true`. The vectors
`agent-local-session-channel`, `agent-authority-inbound-attestation`, and
`relayed-authority-attestation` show this flow.

### Request binding

| Field             | Value                                                         |
| ----------------- | ------------------------------------------------------------- |
| `method`          | Upper-case HTTP method.                                       |
| `path_query`      | Request URI as sent, starting with `/`.                       |
| `headers`         | Only `content-type` and `idempotency-key`, when sent.         |
| `body_sha256`     | Unpadded base64url SHA-256 of the exact body (`BodySHA256`).  |
| `idempotency_key` | Omitted, or equal to `headers["idempotency-key"]`.            |

`NewBinding` builds a binding from the exact header values sent.
