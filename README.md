# nutrihelp-mcp-server

A Model Context Protocol server that lets a NutriHelp user connect their account to an external
AI assistant. It speaks MCP over Streamable HTTP to assistants and authenticated HTTPS to exactly
one backend. It holds no database credential, never contacts Supabase, and owns no business
logic.

## Status

Built on `main` and not deployed anywhere. The request path is in place end to end: offline
token validation against published JWKS, live grant introspection on every request, the
tool-to-scope map, RFC 8693 token exchange with an in-process upstream credential cache, one
tool (`nutrition_lookup`), and the Redis-backed confirmation store that write tools will use.
Tool dispatch requires a backend acknowledgement for its initial audit record. Final
outcomes are queued in shared Redis for delivery to the backend.

| Area                                | State                                                                                                                                                |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/mcp` endpoint                     | Reachable. Protocol revision `2026-07-28` selected exclusively.                                                                                      |
| Origin validation                   | Enforced against an explicit allowlist.                                                                                                              |
| Authentication                      | Token validated offline against published JWKS — algorithm, issuer, audience and token type pinned — then live grant introspection on every request. |
| Discovery                           | Protected resource metadata is served, and the `WWW-Authenticate` challenge points at it.                                                            |
| Tools                               | One registered: `nutrition_lookup`.                                                                                                                  |
| Lint, format, test, coverage, hooks | Installed. `npm run validate` runs them.                                                                                                             |

Authentication is wired but **not yet operable in a deployment**: introspection calls an
authorization server that is not deployed yet and fails closed, so every authenticated request is
refused until that endpoint ships. Do not deploy it publicly in this state. A local run does not
wait on it — "Local development without a backend" below stands up a stand-in and reaches a real
tool call, which is a statement about this server and none about the one it will talk to.

## Requirements

Node 24 LTS **24.22.1 or later within the 24.x line**. `.node-version` selects Node 24,
and `scripts/check-node.mjs` enforces the range in `engines.node`.
The minimum patch level follows the upgraded MCP Inspector's supported
runtime range. Node 22 sits at the exact floor for
type stripping and the MCP Inspector, so a loose `22` pin breaks both silently. Newer majors are
outside the `engines` range.

`npm run validate` starts with `check:node`, which refuses any other major and says so. That check
is deliberate and not skippable: `.node-version`, `engines.node` and `@types/node` all say 24, so
on another major the type checker and the runtime disagree about what exists.

**Check which Node your shell actually has before anything else**, because a version manager that
works in one shell often is not on `PATH` in another, and `npm` resolves `node` from `PATH`:

```bash
node --version    # want v24.22.1 or a later v24.x
```

If it reports something else and you use `fnm`, its alias directory holds the pinned major and can
be put in front for the session. Git Bash on Windows, which is where this was verified:

```bash
export PATH="$HOME/AppData/Roaming/fnm/aliases/default:$PATH"
```

On Linux and macOS that directory is `$HOME/.local/share/fnm/aliases/default/bin` instead. Confirm
the path exists before trusting either: `fnm` itself is often absent from `PATH` even where the
installation is fine, which is the whole reason this note exists.

PowerShell, where `fnm` frequently is not on `PATH` even when it is installed:

```powershell
$env:PATH = "$env:USERPROFILE\AppData\Roaming\fnm\aliases\default;$env:PATH"
```

Run that once per window, before `npm`. Calling `node` by full path is not enough on its own:
`npm run` launches its own `node` from `PATH`, so the scripts would still see the wrong major.

### Release dependency verification

Install the committed dependency graph with `npm ci`, then run `npm run validate` and
`npm run test:integration` with an isolated Redis URL in `MCP_CONFIRMATION_TEST_REDIS_URL`.
The CI workflow supplies its own Redis service. An unset URL skips Redis integration tests;
that skip is not evidence that the integration check passed.

BE-03 updates the MCP server/client to 2.4.0, the Node adapter to 2.1.2 and Inspector to
2.15.0, and refreshes compatible dependency versions in the lockfile. The packages use
independent version lines for the framework adapter and Inspector. Zod and Undici retain
their existing major versions with patched minimums. Vitest and its coverage provider both
move from 4.1.10 to 4.1.12. No audit threshold or test assertion is relaxed.

The release checks run on Linux in CI. On the inspected Windows Node 24.22.1 and 24.22.2
builds, the raw NUL-header conformance case fails: a minimal strict HTTP server accepts a
truncated field instead of rejecting the request. The corresponding Linux check passes.
This is a remaining platform limitation, not a reason to skip the case or claim Windows
conformance. Use the Linux CI result to assess this release gate. The Windows failure is
tracked in [issue #39](https://github.com/Gopher-Industries/nutrihelp-mcp-server/issues/39).
Passing these checks does not complete the separate tool,
authorization, durable-audit or deployment requirements.

## Setup

```bash
npm install
npm run dev
```

`npm run dev` runs the TypeScript entrypoint directly through Node's type stripping. There is no
build step and no watcher to run alongside it. This works because of `verbatimModuleSyntax` plus
`erasableSyntaxOnly`, and it keeps working only while `erasableSyntaxOnly` stays on — it fails
the build the moment someone writes an `enum` or a constructor parameter property. Do not
disable it.

## Configuration

Configuration is validated at startup and the process refuses to start on a missing or malformed
value. Nothing security-relevant defaults.

Twelve variables are read today. Eleven are required and none of them defaults: a missing one
stops the process at startup rather than being filled in.

| Variable                        | Required | Description                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `PORT`                          | Yes      | The port to listen on. Render injects it.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `MCP_ALLOWED_ORIGINS`           | Yes      | Comma-separated origin allowlist. An explicit list, not a regex, not a wildcard.                                                                                                                                                                                                                                                                                                                                                                 |
| `NUTRIHELP_API_BASE_URL`        | Yes      | Base URL of the NutriHelp backend API. **`https:` only** — over cleartext it could be substituted in transit.                                                                                                                                                                                                                                                                                                                                    |
| `MCP_JWKS_URL`                  | Yes      | Where verification keys are fetched from. **`https:` only**, with no exemption for loopback.                                                                                                                                                                                                                                                                                                                                                     |
| `MCP_EXPECTED_ISSUER`           | Yes      | The `iss` claim a token must carry. `https:` only. Stored verbatim — it is compared byte for byte.                                                                                                                                                                                                                                                                                                                                               |
| `MCP_AUTH_SERVER_URL`           | Yes      | The authorization server this service names in its public metadata, and the base of the introspection endpoint. `https:`, no userinfo, query or fragment.                                                                                                                                                                                                                                                                                        |
| `MCP_RESOURCE_IDENTIFIER`       | Yes      | This server's canonical identifier, including its path. Also the expected audience. `https:`, normalised.                                                                                                                                                                                                                                                                                                                                        |
| `MCP_JWKS_CACHE_TTL_S`          | Yes      | How long a fetched key set may be reused, in seconds. Between 60 and 86400.                                                                                                                                                                                                                                                                                                                                                                      |
| `MCP_REQUEST_DEADLINE_MS`       | Yes      | The end-to-end deadline for one request, in milliseconds. Not a per-call timeout. At most 600000.                                                                                                                                                                                                                                                                                                                                                |
| `MCP_CLIENT_ID`                 | Yes      | This server's own client identifier at the authorization server — `iss` and `sub` of every client assertion. An `https:` URL with a **non-empty path**, and it **must differ from `MCP_RESOURCE_IDENTIFIER`**: resource and client are separate registrations there, and the process refuses to start if the two match. Stored verbatim, never normalised, because the authorization server compares it as a string against what was registered. |
| `MCP_CLIENT_ASSERTION_KEY`      | Yes      | This server's own private key, PKCS#8 PEM, for `private_key_jwt` at the introspection and exchange endpoints. Parsed at startup, so an unreadable key stops the process instead of surfacing as an outage on the first request. RSA or EC: startup accepts any asymmetric key, but only those two can sign an assertion, so another type fails on the first request instead.                                                                     |
| `MCP_REVOKED_GRANT_CACHE_TTL_S` | No       | How long an already-inactive grant may be refused from cache, in seconds. Up to 300; **defaults to 0**, meaning ask every time. It never caches an active answer and never permits a call, so it can only ever refuse faster.                                                                                                                                                                                                                    |

`MCP_ALLOWED_ORIGINS` entries are parsed as URLs and reduced to hostnames; the guard is
port-agnostic. A malformed entry fails startup rather than being skipped.

`MCP_EXPECTED_ISSUER` and `MCP_AUTH_SERVER_URL` are different values that usually look the same,
and confusing them is a real failure: one is checked against a claim, the other is published to
anyone who reads the discovery document.

`MCP_CLIENT_ID` and `MCP_CLIENT_ASSERTION_KEY` are the pair used for `private_key_jwt` on every
live introspection (between token validation and scope). The key is this server's own credential,
never logged. **Both must be registered at the authorization server** before this server can serve
a request; an unreachable or unrecognised client fails closed rather than serving unchecked.

More variables land as each module does; these twelve are what the current tree reads. Values come
from the service environment, or from a `.env` file that never overrides one already set. There is no `.env.example`, on purpose — the local values are written out below rather than
kept in a second file that drifts. `JWT_TOKEN`, `SUPABASE_URL` and `SUPABASE_ANON_KEY` are absent
by construction and are not to be added.

## Local development without a backend

Nothing here needs the NutriHelp backend. It does need an authorization server, because the
server will not verify a token without a reachable key set, and that key set must be served over
`https:` — there is no loopback exemption and there will not be one. So a local run stands up a
small issuer beside the server.

> **This walkthrough runs the whole order and ends in a real tool call.** After a token validates,
> the server asks the authorization server at `MCP_AUTH_SERVER_URL` whether the grant is still
> live, checks the scope, takes an upstream credential if the tool's backing endpoint needs one,
> and calls the backend. Step 3 stands all of it up locally — key set, introspection, exchange and
> a stand-in backend — so nothing in this section needs the deployed NutriHelp backend, a real
> authorization server, or a database.
>
> `nutrition_lookup` reads a **public** backing endpoint, so its call carries no credential and
> the exchange endpoint is not reached. That is the intended behaviour, not a gap: exchanging a
> credential for a public read would widen what a leak costs and buy nothing. The stand-in serves
> the exchange anyway, for the first tool that declares otherwise.

`npm run dev:upstreams` does all of it from **one RS256 key pair**: it generates the pair on first
run and reuses it afterwards, serves it as a JWKS document over local HTTPS, and mints an access
token signed by that same key. One key pair is the point — a rejected token can then only mean the
token is wrong, never that a different key was served.

**What it stands up is a stand-in, not a model of the real services.** It verifies no client
assertion, checks no signature on the token it introspects, and hands its exchanged credential to
anyone who asks. It is enough to drive this server through every step it performs, and it is
evidence of nothing about the authorization server this server will talk to in a deployment.

Everything it writes goes to `.dev/`, which is git-ignored: a private signing key, a TLS key and a
token all live there. Nothing in that directory is ever committed.

**The commands in this section are `bash`.** On Windows that means Git Bash, which ships with Git
for Windows and so is on any machine that cloned this repository — and which is also where
`openssl` comes from, since PowerShell carries none. The few lines that behave differently under
PowerShell carry a PowerShell form where they appear.

### 1. Write a `.env`

This block is the **contents** of a file, not commands to paste at a prompt. Create `.env` in the
repository root and put this in it:

```ini
PORT=3000
CONFIRMATION_STORE=shared
REDIS_URL=redis://127.0.0.1:16380
MCP_ALLOWED_ORIGINS=http://localhost:6274,http://127.0.0.1:6274
MCP_JWKS_URL=https://127.0.0.1:8443/jwks
MCP_EXPECTED_ISSUER=https://127.0.0.1:8443
MCP_AUTH_SERVER_URL=https://127.0.0.1:8443
MCP_RESOURCE_IDENTIFIER=https://localhost:3000/mcp
MCP_JWKS_CACHE_TTL_S=60
MCP_REQUEST_DEADLINE_MS=10000
MCP_CLIENT_ID=https://localhost:3000/client
NUTRIHELP_API_BASE_URL=https://127.0.0.1:9443
```

`MCP_CLIENT_ASSERTION_KEY` is required too and is deliberately not in this file. It is a private
key, so step 2 generates it into `.dev/` and step 4 hands it to the server from there.

`NUTRIHELP_API_BASE_URL` is the stand-in backend, on a second port and served from the same
certificate as the key set. `MCP_AUTH_SERVER_URL` and `MCP_JWKS_URL` name one origin on purpose:
they mean different things in a deployment, and here one process answers for both.
`MCP_CLIENT_ID` has a path because the server refuses to start if it equals
`MCP_RESOURCE_IDENTIFIER` — client and resource are separate registrations.

Two of these look wrong and are not. `MCP_RESOURCE_IDENTIFIER` is `https:` while the dev server
listens on `http:`, because it is an identifier and an audience rather than an address anything
dials. And the issuer URLs use `127.0.0.1` rather than `localhost`, so nothing depends on which
address family `localhost` happens to resolve to first.

The Inspector's browser client sends its own origin, which is why `6274` appears in the allowlist.
The port in that value is decorative — entries are reduced to hostnames — but writing the origin
out in full is what the variable is for.

### 2. Generate a certificate for the issuer

Self-signed, into `.dev/`, never committed. Both names matter: the certificate has to cover the
host in `MCP_JWKS_URL`, and it has to be usable as its own trust anchor.

```bash
mkdir -p .dev
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout .dev/tls-key.pem -out .dev/tls-cert.pem -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE"
```

`MSYS_NO_PATHCONV=1` is inert on Linux and macOS and load-bearing under Git Bash, where MSYS
otherwise rewrites the leading slash of `-subj "/CN=localhost"` into a Windows path and `openssl`
exits 1 complaining that the subject name is not in the expected format. Do not reach for the
`-subj "//CN=localhost"` workaround instead: on OpenSSL 3 that exits 0, warns
`Skipping unknown subject name attribute`, and hands back a certificate with an empty subject.

The same block in PowerShell, which continues a line with a backtick rather than a backslash and
rewrites no paths:

```powershell
New-Item -ItemType Directory -Force .dev
openssl req -x509 -newkey rsa:2048 -nodes `
  -keyout .dev/tls-key.pem -out .dev/tls-cert.pem -days 365 `
  -subj "/CN=localhost" `
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" `
  -addext "basicConstraints=critical,CA:TRUE"
```

If PowerShell cannot find `openssl`, Git for Windows bundles one at `C:\Program Files\Git\usr\bin`.

Then this server's own client assertion key, the private key it signs `private_key_jwt` with. The
same line works in both shells:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out .dev/client-assertion-key.pem
```

`genpkey` writes PKCS#8, the form this variable is documented to take. The server parses the key at
startup, so an unreadable one stops the process there rather than on the first request.

#### Then protect the directory

`.dev/` holds three secrets, and they are not the same kind of thing:

- **`.dev/tls-key.pem`**, the private key of the certificate above. `CA:TRUE` plus step 4 makes that
  certificate a trust anchor the dev process honours for **every** outbound TLS connection it opens,
  not just the key set fetch, so whoever holds this key can impersonate any host to that process.
- **`.dev/signing-key.json`**, the RS256 key `npm run token:test` signs with. Whoever holds it can
  mint a token this server accepts. `openssl` writes the first; the issuer script writes the second,
  which is how a recipe that protected only the `openssl` output left the more directly useful of the
  two readable by every local account.
- **`.dev/client-assertion-key.pem`**, this server's own client key. Whoever holds it can
  authenticate to the authorization server as this server.

`.dev/inspector.json` carries a live token minted by the signing key, so it is worth the same care.

Protect the **directory**, not a list of files. Five files land in `.dev/` between step 2 and step
3, and more will as this server grows; a list of them has to be maintained by hand and is wrong on
the day a sixth appears, whereas the directory is a boundary that cannot drift.

On Linux and macOS one line does it:

```bash
chmod 700 .dev
```

`openssl` and the issuer both leave their files mode 644. Mode 700 on the directory withholds the
traverse bit from everyone else, so no other local account can open a path through it — including
files written later. The files keep their own 644, so the directory _is_ the protection: a key
copied out of `.dev/` leaves it behind.

**On Windows that line does nothing, and running it is worse than skipping it** — it exits 0 and
leaves you believing the directory is protected. Git for Windows mounts every drive `noacl`, so
`chmod 700` succeeds silently and `ls -ld .dev` still reports `drwxr-xr-x`. What actually governs
the directory is the NTFS access list it inherits from above, and a checkout outside your own
profile typically inherits `BUILTIN\Users:(I)(RX)` — every local account can read both keys.

**Do not go looking for that entry, though — it is rarely the only one and often not the worst.**
An inherited list can carry others that grant more: `NT AUTHORITY\Authenticated Users:(I)(M)` is
one such entry, and `(M)` is Modify, so an account holding it can rewrite the signing key rather
than merely read it. Which entries any particular checkout inherits depends on where it sits, so
**no list of names is the check** — hunting for this second name is the same mistake as hunting
for the first. The question is not _"is `BUILTIN\Users` present"_ but _"is anything other than me
present"_. Replace the inherited list with your own account:

```bash
# Git Bash
MSYS_NO_PATHCONV=1 icacls .dev /inheritance:r /grant:r "$USERNAME:(OI)(CI)(F)"
```

```powershell
# PowerShell
icacls .dev /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)(F)"
```

`/inheritance:r` drops the inherited entries rather than adding beside them, and `/grant:r` replaces
any explicit entry for that account rather than merging into it. `(OI)(CI)` is what carries the
grant down: dropping the parent's inheritable entries propagates into the files already in `.dev/`,
and anything written there afterwards inherits your entry alone. `(F)` rather than `(R,W)` because
this is a directory you own and keep rewriting — the issuer replaces files in it on every run.

Check both halves, because only the directory was named:

```bash
MSYS_NO_PATHCONV=1 icacls .dev
MSYS_NO_PATHCONV=1 icacls .dev/tls-key.pem
```

Your account should be the only line in each — `(OI)(CI)(F)` on the directory, `(I)(F)` on the file.
Read it as a whole list and check that nothing else is on it; do not scan for a particular name,
for the reason above. The file is the half worth looking at, because it existed before the
directory was stamped: seeing `(I)(F)` **alone** on it is what proves the inherited entries are
gone rather than still sitting on a key that was already there. The listing drops the SYSTEM and
Administrators entries too, which changes nothing an administrator could not already do by taking
ownership. Unlike the
`openssl` block above, `MSYS_NO_PATHCONV=1` is precautionary here rather than load-bearing:
`/inheritance:r` and `/grant:r` carry a colon, so MSYS leaves them alone with or without it.

`.dev/signing-key.json` is not checked here because it does not exist yet — the issuer writes it in
step 3, and step 3 checks it there.

**Do not reach for `/T` to force that propagation.** It applies the same operation to every file
underneath, and on a file `(OI)(CI)` are container-inheritance flags that grant nothing: `/grant:r`
lands nowhere while `/inheritance:r` strips the inherited entries, leaving the key with an empty
access list that not even you can read or rewrite, and leaving the issuer unable to replace its own
files on the next run. It would also make `MSYS_NO_PATHCONV=1` load-bearing here, since a bare `/T`
has no colon and MSYS rewrites it to `T:/`.

### 3. Run the stand-in services, and leave them running

```bash
npm run dev:upstreams
```

It prints the address of every endpoint it serves, the issuer, the audience and a token valid for
one hour, and it writes three files: the token to `.dev/token.txt`, a second token to
`.dev/token-narrow-scope.txt`, and an Inspector session config to `.dev/inspector.json` carrying
the first one. It logs every call the server makes to it, which is the point of leaving it in a
window you can see.

The second token carries every scope except the one `nutrition_lookup` requires. Step 5 uses it to
show the scope check refusing a tool the grant does not cover, which is a different refusal from
the token being bad.

If a key set is all you want — no introspection, no exchange, no backend — the narrower issuer is
still there, and it binds the same port, so run one or the other and not both:

```bash
npm run token:test
```

On Windows, this is the point at which the signing key exists, so this is where it can be checked:

```bash
MSYS_NO_PATHCONV=1 icacls .dev/signing-key.json
```

Your account with `(I)(F)`, and nothing else. The `(I)` is the whole point — this file was created
after step 2 stamped the directory, so an inherited-only entry is what shows that a file written
later still lands protected without the recipe naming it. That matters more here than for the TLS
key: whoever holds this one can mint a token this server accepts.

### 4. Run the server, told to trust that certificate

```bash
MCP_CLIENT_ASSERTION_KEY="$(cat .dev/client-assertion-key.pem)" \
  NODE_EXTRA_CA_CERTS=.dev/tls-cert.pem npm run dev
```

In PowerShell that prefix is not a thing, so set both first:

```powershell
$env:MCP_CLIENT_ASSERTION_KEY = Get-Content -Raw .dev/client-assertion-key.pem
$env:NODE_EXTRA_CA_CERTS = '.dev/tls-cert.pem'; npm run dev
```

The key goes in the environment, not in `.env`, so the private key stays inside the protected
directory. A value already in the environment wins over `.env`, so the two do not fight.

Without it the key set fetch fails and **every** token is answered `503`, with
`upstream_failure.key_set_unreachable` in the log — the key set could not be consulted, so nothing
is known about the credential and it is not treated as the token's fault. Reach for
`NODE_EXTRA_CA_CERTS` and not `NODE_TLS_REJECT_UNAUTHORIZED=0`: the second one disables
certificate verification for the whole process, including the calls this server makes outbound.

### 5. Check it

In a third terminal. `TOKEN` is the string the issuer printed — or read it back out of the
Inspector config it wrote, which is the same token:

```bash
TOKEN=$(node -p "require('./.dev/inspector.json').mcpServers.nutrihelp.headers.Authorization.slice(7)")
```

```powershell
$TOKEN = node -p "require('./.dev/inspector.json').mcpServers.nutrihelp.headers.Authorization.slice(7)"
```

```bash
# the discovery document — public, no token
curl -s http://localhost:3000/.well-known/oauth-protected-resource/mcp

# no token: 401 with a challenge naming that document
curl -s -i -X POST http://localhost:3000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}}}}'

# with the printed token: 200, and the listing names nutrition_lookup
curl -s -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}}}}'

# a tool call: the stand-in backend answers, and what comes back is bounded and projected
curl -s -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: nutrition_lookup' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"nutrition_lookup","arguments":{"food":"apple"},"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}}}}'
```

`200` on the listing means three things answered in order: the token verified against the key set,
the grant check was answered `active`, and the scope the method needs was in both the token and
the grant. The stand-in's window shows each call as it arrives — and shows a fresh introspection
call for **every** request, `tools/list` included, which is the only way to see that the order is
what it claims.

`503` there means the token was accepted and something after it could not be asked — the retryable
class, never an authentication failure. That is what this step returned before step 3 served
introspection, and it is what it returns again if the stand-in is not running. A `401` means the
token itself was refused, or that the grant is no longer active.

The tool call returns what the stand-in backend served, cut to the tool's own ceiling and projected
through its field allowlist rather than passed through. Each row the stand-in serves carries two
fields the allowlist does not name, one of them an email address, and neither comes back — an
allowlist that is never handed anything to drop looks exactly like no allowlist at all. The
backend's log line names which credential arrived, and for this tool the right answer is none.
What must never appear on that line is the token the client sent inbound.

Asking for a food with several matches returns candidates and no rows, and the tool asks to be
called again with the `id` of the one you want. Adding `"id": 101` to the arguments returns that
one record.

Two refusals are worth seeing, because they are refusals for different reasons and both look like
"it did not work" from the client:

```bash
# a token carrying every scope but the one this tool needs: 403, before dispatch
NARROW=$(cat .dev/token-narrow-scope.txt)
curl -s -i -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer $NARROW" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: nutrition_lookup' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
        "name":"nutrition_lookup","arguments":{"food":"apple"},"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}}}}' \
  | grep -iE '^HTTP/|^www-authenticate'

# the user disconnects the assistant. Nothing restarts and no cache is cleared
touch .dev/REVOKED

# the very next call, with the same good token: 401
curl -s -i -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: nutrition_lookup' \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
        "name":"nutrition_lookup","arguments":{"food":"apple"},"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{}}}}' \
  | grep -iE '^HTTP/|^www-authenticate'

# reconnect: the same token works again on the next call
rm .dev/REVOKED
```

The first is `403` with `error="insufficient_scope"`: the token is fine and the grant is live, and
the scope the tool requires is in neither. The second is `401`: the token is still signed, still
unexpired and still audience-correct, and the only thing that changed is the answer the
authorization server gave. That answer is asked for on **every** request, which is why a disconnect
takes effect on the next call rather than when something expires.

**The challenge that comes back with the `401` names a URL you cannot dial in this setup, and that
is not a fault.** It reads
`WWW-Authenticate: Bearer resource_metadata="https://localhost:3000/.well-known/oauth-protected-resource/mcp"`
— `https:`, because it is built from `MCP_RESOURCE_IDENTIFIER`, which step 1 explains is an
identifier and an audience rather than an address. The dev server listens on plain `http:`, so
dialling that URL verbatim fails the TLS handshake rather than returning the document
(`curl: (35) schannel: ... SEC_E_INVALID_TOKEN`, or `OpenSSL ... wrong version number`). Swap the
scheme to `http:` and it answers — which is what the first curl above already does. In a deployed
configuration the identifier and the address are the same URL and the challenge is dialable as
printed.

The same checks in PowerShell. Each envelope is built once as a hashtable and handed to
`ConvertTo-Json`, so there is no quoting to get wrong:

```powershell
$body = @{
  jsonrpc = '2.0'
  id      = 1
  method  = 'tools/list'
  params  = @{
    _meta = @{
      'io.modelcontextprotocol/protocolVersion'    = '2026-07-28'
      'io.modelcontextprotocol/clientCapabilities' = @{}
    }
  }
} | ConvertTo-Json -Depth 6

$callBody = @{
  jsonrpc = '2.0'
  id      = 2
  method  = 'tools/call'
  params  = @{
    name      = 'nutrition_lookup'
    arguments = @{ food = 'apple' }
    _meta     = @{
      'io.modelcontextprotocol/protocolVersion'    = '2026-07-28'
      'io.modelcontextprotocol/clientCapabilities' = @{}
    }
  }
} | ConvertTo-Json -Depth 6

$headers = @{
  'Accept'               = 'application/json, text/event-stream'
  'MCP-Protocol-Version' = '2026-07-28'
  'Mcp-Method'           = 'tools/list'
}

$callHeaders = @{
  'Accept'               = 'application/json, text/event-stream'
  'MCP-Protocol-Version' = '2026-07-28'
  'Mcp-Method'           = 'tools/call'
  'Mcp-Name'             = 'nutrition_lookup'
}

# the discovery document — public, no token
Invoke-RestMethod http://localhost:3000/.well-known/oauth-protected-resource/mcp | ConvertTo-Json

# no token: 401 with a challenge naming that document
try {
  Invoke-WebRequest -Method Post -Uri http://localhost:3000/mcp `
    -Headers $headers -ContentType 'application/json' -Body $body -UseBasicParsing
} catch {
  $r = $_.Exception.Response
  "$([int]$r.StatusCode) $($r.StatusDescription)"
  "WWW-Authenticate: $($r.Headers['WWW-Authenticate'])"
}

# with the printed token: 200, and the listing names nutrition_lookup
$authed = $headers.Clone()
$authed['Authorization'] = "Bearer $TOKEN"
Invoke-RestMethod -Method Post -Uri http://localhost:3000/mcp `
  -Headers $authed -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 8

# a tool call
$authedCall = $callHeaders.Clone()
$authedCall['Authorization'] = "Bearer $TOKEN"
Invoke-RestMethod -Method Post -Uri http://localhost:3000/mcp `
  -Headers $authedCall -ContentType 'application/json' -Body $callBody | ConvertTo-Json -Depth 8

# a token carrying every scope but the one this tool needs: 403, before dispatch
$narrow = $callHeaders.Clone()
$narrow['Authorization'] = 'Bearer ' + (Get-Content .dev/token-narrow-scope.txt -Raw).Trim()
try {
  Invoke-WebRequest -Method Post -Uri http://localhost:3000/mcp `
    -Headers $narrow -ContentType 'application/json' -Body $callBody -UseBasicParsing
} catch {
  $r = $_.Exception.Response
  "$([int]$r.StatusCode) $($r.StatusDescription)"
  "WWW-Authenticate: $($r.Headers['WWW-Authenticate'])"
}

# the user disconnects the assistant. Nothing restarts and no cache is cleared
New-Item -ItemType File .dev/REVOKED -ErrorAction SilentlyContinue | Out-Null

# the very next call, with the same good token: 401
try {
  Invoke-WebRequest -Method Post -Uri http://localhost:3000/mcp `
    -Headers $authedCall -ContentType 'application/json' -Body $callBody -UseBasicParsing
} catch {
  $r = $_.Exception.Response
  "$([int]$r.StatusCode) $($r.StatusDescription)"
  "WWW-Authenticate: $($r.Headers['WWW-Authenticate'])"
}

# reconnect: the same token works again on the next call
Remove-Item .dev/REVOKED
```

`Invoke-WebRequest` throws on any non-2xx status, so every refusal this step is looking for arrives
as an exception rather than as a return value. That is what the `try`/`catch` is for:
`$_.Exception.Response` carries the status and the `WWW-Authenticate` header, and a JSON-RPC body
has to be pulled off the response stream with a `StreamReader` because it is not buffered onto the
exception. A bare `Invoke-WebRequest` with no `catch` reports `The remote server returned an error:
(401) Unauthorized.` and throws the challenge away, which is the one part worth reading. The two
calls that succeed use `Invoke-RestMethod` instead, which parses the JSON-RPC response for you.

The native cmdlets are given rather than `curl.exe` because that is where this goes wrong under
PowerShell. Bare `curl` is an alias for `Invoke-WebRequest`, which binds `-s` to its own
`-SessionVariable` and fails on a missing argument before anything is sent, so the `bash` lines
above need `curl.exe` spelled out in full, plus backticks for the line continuations — and then
PowerShell 5.1 strips the quotes out of a native command's arguments and puts `{jsonrpc:2.0,...}`
on the wire unless every quote inside `-d` is backslash-escaped. `ConvertTo-Json` over a hashtable
has no quoting step to get wrong.

### 6. The Inspector

```bash
npm run inspect
```

That opens the web UI on `http://localhost:6274` with `.dev/inspector.json` preloaded, and toggling
the `nutrihelp` server on connects. With only the narrower issuer of step 3 running it **does not
connect**: the Inspector's first request carries the token, so it meets the same live grant check
as step 5, and with nothing to answer that check it gets `503`.

For a headless check, the same config drives the CLI:

```bash
npx mcp-inspector --cli --config .dev/inspector.json --server nutrihelp --method initialize
npx mcp-inspector --cli --config .dev/inspector.json --server nutrihelp --method tools/list
```

The first returns this server's own name, version and negotiated protocol revision
(`"protocolVersion": "2026-07-28"`); the second returns `nutrition_lookup` with its schema.
An empty tool list from the Inspector is not evidence of anything:
it also reports `{"tools": []}` for a client that never connected at all, so it must never be read
as a passing check. Evidence that the tool list works is a response the server actually sent,
naming `nutrition_lookup`.

Two things in `.dev/inspector.json` are load-bearing, and both are why the Inspector is driven
from a config file rather than from flags:

- `"protocolEra": "modern"`. The Inspector defaults to the legacy era, which this server rejects
  with `-32022 Unsupported protocol version`. There is no command-line flag for it — the setting
  exists only in the config file. (`"auto"` also reaches the modern leg and was checked; `"modern"`
  is what the generated file writes, because it says what is intended.)
- The bearer token sits in `headers`, not on `--header`. The web client refuses `--header`
  alongside `--config`, so putting the token in the file is what makes one recipe serve the web UI
  and the CLI alike. Without a token the CLI does not fail with a `401`: it fails at version
  negotiation, saying the server did not offer `2026-07-28`, because the `401` is buried inside
  the connect probe.

The token expires after an hour. Stop the stand-in services and start them again for a fresh one:
the key pair is reused, so the MCP server needs no restart and the Inspector config is rewritten
in place. Starting a second copy while the first still holds the port refuses to start, says so,
and changes nothing — the old token stays valid until it expires.

## Commands

```bash
npm run dev              # node --watch on the TypeScript entrypoint, no build step
npm run build            # tsc -p tsconfig.build.json  ->  dist/
npm start                # node dist/server.js

npm run typecheck        # tsc --noEmit
npm run lint             # eslint .
npm run format:check     # prettier --check .   (npm run format rewrites)

npm test                 # unit
npm run conformance      # protocol conformance
npm run test:security    # security suite
npm run test:controls    # the control files that validate chains, one invocation each
npm run test:integration # real Redis; see Confirmation store below
npm run coverage         # vitest run --coverage

npm run dev:upstreams    # local stand-ins for the authorization server and the backend, plus a
                         #   token. Leave it running; it logs every call the server makes
npm run token:test       # the same issuer with none of the other endpoints: key set and a token
npm run inspect          # MCP Inspector against .dev/inspector.json

npm run validate         # check:node + typecheck + lint + format:check + test + conformance
                         #   + test:controls + security:audit
```

`test/unit/readmeRecipe.test.ts` loads this README and checks the local-development recipe
against the real config loader, so editing that recipe can fail `npm test`.

`validate` is what the husky `pre-push` hook runs. It is not full CI parity and does not claim to
be: coverage, secret scanning, `test:security` and `test:integration` are not chained into it.
Run `npm run coverage` before opening a pull request that touches the auth, consent or tool directories,
and `npm run test:security` for any change to the authorization path.

## Calling the endpoint

Protocol revision `2026-07-28` is selected exclusively — 2025-era traffic is rejected rather than
served. That revision asks for more than a bare JSON-RPC body, and a request missing any of it
fails before dispatch. Five things are required together:

1. `Authorization: Bearer <token>`. Absent, `401` with a `WWW-Authenticate` challenge naming the
   discovery document. See "Local development without a backend" above for where a token comes
   from.
2. `MCP-Protocol-Version: 2026-07-28` as a header. Absent, you get `-32022`.
3. An `Mcp-Method` header naming the same method as the body. Mismatched or absent, `-32020`.
4. A `params._meta` envelope carrying `io.modelcontextprotocol/protocolVersion` and
   `io.modelcontextprotocol/clientCapabilities`. Absent, `-32602` naming the missing keys.
5. `Accept: application/json, text/event-stream`, for Streamable HTTP.

A real MCP client sends all five for you. The reason to write them down is that hand-testing with
`curl` fails five times in a row otherwise, each with a different error code, and the errors do
not obviously point at one another. This is `bash` again — see the note at the end of step 5 for
what PowerShell does to it.

```bash
curl -s -X POST http://localhost:3000/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/list",
    "params": {
      "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
      }
    }
  }'
```

Sent as written, with no `Authorization` header, that returns `401` with a Bearer challenge — the
expected response, not a misconfiguration. With a valid token it returns the tool listing, provided
something is answering the live grant check: against a deployment whose authorization server is not
there yet it is refused `503`, and locally that is what step 3 stands up.

There is no `initialize` handshake, no session identifier and no sticky routing. Every request
stands alone.

### Origin policy

| `Origin` header                            | Result     |
| ------------------------------------------ | ---------- |
| Absent                                     | Allow      |
| Empty string                               | Allow      |
| Present, hostname on the allowlist         | Allow      |
| Present, hostname not on the allowlist     | Reject 403 |
| Present, malformed or the literal `"null"` | Reject 403 |

Absent and empty-string pass because non-browser MCP clients do not send an `Origin`. A browser
sends a real origin or the literal `null`, never an empty one.

## Deliberately absent

These are decisions, not gaps. Re-adding any of them reverses a design decision rather than
filling a hole.

- **No Supabase.** No client, no `SUPABASE_URL`, no `SUPABASE_ANON_KEY`. Every piece of NutriHelp
  data is reached through the backend over authenticated HTTPS. There is no exception for reads,
  for performance, for local development, or for a test.
- **No `JWT_TOKEN` and no shared symmetric secret.** Inbound tokens are verified against
  published JWKS with the algorithm list, issuer, audience and type all pinned. This server
  verifies against a public key and mints nothing.
- **No ngrok tunnel.** Public access goes through a proper deployment with login. A tunnel to a
  development instance sits outside the origin allowlist and the rate limits.
- **No `.env.example`.** The variables and a working set of local values are written out under
  Configuration and "Local development without a backend" instead. A second file listing the same
  names goes stale silently, and the one place people look for a name is the prose that explains
  what it does.
- **No `.npmrc`.** `legacy-peer-deps` would silently swallow the TypeScript peer-range conflict
  and install a lint stack that cannot parse the code, producing a lint job that runs, reports
  green, and checks nothing.
- **No second HTTP client.** Outbound calls go through one module, so the identity deny-list and
  the credential attachment cannot be bypassed.

## Design documents

The implementation plan, architecture, code style, testing policy and execution log are held by
the team and tracked on the MS Teams Planner board. They are deliberately not committed to this
repository, so a fresh clone does not carry them — ask the MCP team lead rather than
reconstructing intent from the code.

## Confirmation store

### Meal recording and deployment

Only `CONFIRMATION_STORE=shared` is accepted. `REDIS_URL` must name the shared Redis
service (`redis:` or `rediss:`); there is no stateless or in-memory deployment option.
Start local Redis before running the development server, for example:

```powershell
docker run --detach --rm --name nutrihelp-meal-redis -p 127.0.0.1:16380:6379 redis:7-alpine
docker exec nutrihelp-meal-redis redis-cli ping
```

Startup opens Redis before listening and refuses to start if it is unavailable.
The lease exceeds the request deadline; shutdown closes the store.
The registry owns authorization, scope checks, credential exchange and result framing.
The meal tool binds confirmations to the live grant's subject, client and grant identifiers.
It previews the exact snapshot, then writes only after a matching confirmation.
Unknown, expired and mismatched tokens return a new preview requiring fresh user confirmation;
only mismatches emit a narrow, token-free security anomaly.
The backend receives the SHA-256 digest as Idempotency-Key and the exchanged credential.
Backend errors never return their body; 401/403 are upstream failures, not login challenges.
Completed results and replays expose only the receipt id and status.

Tool dispatch posts a signed event to `/api/security-events/mcp` on the configured backend.
The backend needs its audit migration, matching audit endpoint audience and the MCP service's registered public key.
The registry waits for acknowledgement of the same event ID and `started` phase before exchanging a credential or calling a business endpoint.
After dispatch, the MCP service saves the completed audit event in shared Redis before attempting delivery, including when the tool failed or its deadline expired. The queue stores the redacted event and its retry bookkeeping. The worker signs each attempt afresh and removes the event only after the backend acknowledges the same event ID and completion phase. Independent workers share reservations. An interrupted attempt becomes eligible again after 5 seconds, then 10, 20 and so on up to 5 minutes. An unacknowledged event remains pending across MCP restarts. Duplicate deliveries are safe with the idempotent intake in backend PR #21. A retry only sends an audit event.

#### Staging and production operations

- Use persistent Redis with a no-eviction policy and sufficient capacity. Keep the same Redis database, backend endpoint and client ID across MCP restarts. Drain or migrate pending entries before changing them. Redis data loss can lose pending events.
- Forward structured operational logs to an access-controlled store outside the MCP host and retain them for **at least 90 days**. Route alerts to the MCP service owner for `audit_outbox_unavailable`, `mcp_audit_completion_undelivered_total` (enqueue failure), and unresolved `audit_completion_retry_pending` events. Resolve delivery alerts on `audit_completion_acknowledged` for the same event ID. The backend is the authoritative record.
- A process can stop after the business operation and before saving its outcome. Schedule the following read-only check against the backend and alert the MCP owner on results. Use a grace period exceeding the configured request deadline and normal delivery lag (10 minutes shown). Investigate by event ID. Never rerun a business operation to fill a gap.

```sql
SELECT s.event_id, s.received_at
FROM public.mcp_audit_events AS s
WHERE s.phase = 'started'
  AND s.received_at < now() - interval '10 minutes'
  AND NOT EXISTS (
    SELECT 1 FROM public.mcp_audit_events AS c
    WHERE c.event_id = s.event_id AND c.phase = 'completion'
  );
```

Before release, exercise an intake outage in staging and verify the off-host log, owner notification, eventual backend completion and alert resolution. The deployment owner configures the log drain, retention, scheduled check and notification destination.

The module at `src/consent/confirmation.ts` retains the `pending` / `in_progress` /
`done` state model. It accepts a local `{ eval }` port and does not import the
upstream client. `connectConfirmationStore` in `src/server.ts` opens the connection
and passes it to `createConfirmationStore`. Redis scripts are the authority for
claims and completion; no local fallback is used.

Importing the composition root for connection tests does not start the HTTP server;
`npm run dev` and `npm start` still do.

### Caller contract

- Bind to verified user, assistant, connection and tool, and the exact validated arguments.
- Recheck live authorization before `execute`, including replay reads.
- Supply `requestDeadlineMs` on every execution from the trusted remaining request
  budget. It must be positive and strictly less than `leaseMs` (default 30 seconds).
  A missing or unsafe budget fails before a Redis claim or write.
- The writer receives `deadlineMs` after claim time has been deducted and must enforce
  that remaining budget on outbound calls. The store bounds its wait too, but cannot
  cancel a callback's external side effects. Backend idempotency remains required.
- Forward `idempotencyKeyHash` unchanged as the lowercase SHA-256 `Idempotency-Key`.
- Writers return an object with a string `id` (1–256 characters) and optionally a
  string `status` (1–64 characters). Only these fields are stored and returned, on
  first success and replay. Full meal details or personal fields are discarded.
  Invalid projected output becomes a sanitized upstream error and retains the
  uncertain-write recovery path. Existing full cached results are projected on read.

Errors extend the existing `McpError` taxonomy. Invalid inputs are `invalid_input`;
storage, writer, result and lost-attempt failures are `upstream_failure`. Invalid
or expired confirmations use `confirmation_required`. A binding/argument mismatch
has log-only `detailCode: confirmation_mismatch`, while an expired/unknown token
has `invalid_confirmation`; model payloads are identical and contain no submitted
token, identity or arguments. Callers should send `toLog()` to their existing audit
path, not raw exceptions.

Redis reconnects with up to eight retries and capped exponential delay plus jitter
(100–2099 ms). Commands during disconnection fail immediately and are never queued
for a later write. Explicit `close()` is terminal. After retry exhaustion the
composition layer must reconnect the store. A live lease is reported before
confirmation expiry, so an in-flight write is not incorrectly called expired.

### Tests

With Node 24 and Docker, from the repository directory (PowerShell):

```powershell
npm.cmd ci
docker run --detach --rm --name nutrihelp-confirmation-redis -p 127.0.0.1:16380:6379 redis:7-alpine
docker exec nutrihelp-confirmation-redis redis-cli ping
$env:MCP_CONFIRMATION_TEST_REDIS_URL = "redis://127.0.0.1:16380"
npm.cmd run validate
npm.cmd run test:integration
npm.cmd run test:security
npm.cmd run coverage
docker stop nutrihelp-confirmation-redis
Remove-Item Env:MCP_CONFIRMATION_TEST_REDIS_URL
```

`test:integration` skips with an explicit reason only if the environment variable is
absent. An empty, malformed, non-local or unreachable configured URL is an error.
An empty test glob is also an error. The GitHub Actions workflow supplies its own
Redis service, so the real integration suite runs in CI.

The integration suite uses the production Lua scripts and independent connections.
It also executes two independently mutated scripts in Redis: one without the
binding/argument comparison and one without the `done` short-circuit. Each must
break its corresponding safety assertion. These fault-injection tests leave the
production scripts unchanged. The connection recovery test drops a TCP proxy's
sockets, checks fail-closed behavior, then restores connectivity to the same store.
Only keys created by this suite are deleted; no database flush is used.

The write callback is a simulated idempotent backend in these tests. Real Redis
coverage does not establish deployed backend integration. Existing security suite
failures must be reported separately from this suite's results.

The coverage configuration requires at least 90% branch coverage for `src/consent/**`,
with the matching directory included in the coverage-policy guard. Report the full
coverage results alongside security failures; a known security failure is not a
green overall test run.
