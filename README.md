> [!NOTE]
> <strong>Experimental: Sandbox Kit v3</strong>
>
> This kit uses the experimental [Sandbox Kit specification](https://github.com/docker/sandbox-kit-spec), specifically [v3](https://github.com/docker/sandbox-kit-spec/blob/main/docs/spec/SPEC-v3.md). The format and runtime behavior may change before v3 is stable.

# snyk-evo-ads

A Docker Sandboxes mixin (`kind: mixin`), requiring **sbx 0.55.0 or later**
(for proxy-managed credential destination enforcement and `sbx/claude` v3 kit
support).
The kit installs whichever Snyk components you request — Agent Scan, Agent
Guard, and/or Snyk Studio — directly from their public release channels, and
can route npm, pip and uv through Snyk Dependency Firewall (preview). It
stages optional corporate certificates, installs the requested components,
and runs Agent Scan at startup and after a 15-minute pause between attempts.
There is no dependency on Snyk-internal infrastructure or any tenant-side
configuration: what gets installed is exactly what you ask for.

## Quick Start

Store your Snyk credential once on the host, then launch your agent with the
published v3 kit:

```bash
# Free-tier Agent Scan, Snyk Studio, and/or Dependency Firewall:
sbx secret set snyk
# Or enterprise Agent Scan / Agent Guard:
# sbx secret set snyk-ads-push-key

sbx run <agent> --kit snyk/snyk-evo-ads:1.3.0
```

Your real token or push key stays in the host secret store; the sandbox only
sees a placeholder, and the `sbx` proxy injects the real credential on outbound
HTTPS requests to Snyk. Select what to install with
`-e SNYK_COMPONENTS=scan,guard,studio`, a comma-separated list of `scan`,
`guard`, `studio`, and/or `firewall`; it defaults to `scan` when omitted. See
[Components](#components) for details.

**Note:** Snyk publishes this kit as `snyk/snyk-evo-ads` on Docker Hub. The
older copies under Docker's `sbx/` namespace (`sbx/snyk-evo-ads` and the v2
`sbx/snyk-evo-ads-kit`) may lag behind this repo; use `snyk/snyk-evo-ads`.

## Running from a local clone

```bash
git clone https://github.com/snyk/evo-ads-sbx-kit.git && cd evo-ads-sbx-kit
sbx run <agent> --kit "$PWD"
```

`sbx run` rejects a bare `--kit .`, so pass the absolute path as above.

If your network uses TLS interception, [stage your corporate root
certificate](#staging-the-corporate-ca-certificate) before creating the
sandbox.

## Repository layout

```text
snyk-evo-ads/
├── README.md
├── snyk-evo-ads.yaml
├── snyk-evo-ads.dockerfile
├── snyk-evo-ads-context.md
├── files/home/
│   ├── .snyk-kit/   # Component selection, auth, and download helpers
│   └── corp-ca/     # Optional corporate root certificates
└── tests/           # Offline unit tests, Docker CA trust-store checks, and
                     # the live Dependency Firewall probe
```

## Components

Select what to install with `SNYK_COMPONENTS`, a comma-separated list of
`scan`, `guard`, `studio`, and/or `firewall`. It defaults to `scan` when omitted.

| Component | Host secret (`sbx secret set`) | Notes |
| --- | --- | --- |
| `scan` (Agent Scan) | `snyk` (`SNYK_TOKEN`), or `snyk-ads-push-key` (`SNYK_ADS_PUSH_KEY`) | Free-tier with a token, or enterprise upload with a push key |
| `guard` (Agent Guard) | `snyk-ads-push-key` (`SNYK_ADS_PUSH_KEY`) | `SNYK_TENANT_ID` is optional — Agent Guard only needs it for the interactive push-key-minting flow this kit never uses |
| `studio` (Snyk Studio) | none to install | Optional `snyk` (`SNYK_TOKEN`) authenticates its Snyk CLI afterward (or run `snyk auth` inside the sandbox) |
| `firewall` (Snyk Dependency Firewall, preview) | `snyk` (`SNYK_TOKEN`), plus `-e SNYK_TENANT_ID` | Routes npm, pip and uv through the tenant's Snyk registry; see [Dependency Firewall](#dependency-firewall-preview) |

Agent Scan and Agent Guard are the same `agent-scan` binary (downloaded once, from
[github.com/snyk/agent-scan releases](https://github.com/snyk/agent-scan/releases),
SHA-256 verified) and always live at
`~/.local/share/snyk-agent-scan/agent-scan`, in every mode. Studio is a
separate binary from
[github.com/snyk/studio-recipes releases](https://github.com/snyk/studio-recipes/releases),
downloaded and verified the same way.

### Storing credentials (`sbx secret set`)

The kit declares optional `com.docker.sandbox/credential@1` capabilities with
`proxyManaged: true` for two services:

- **`snyk`** (`SNYK_TOKEN`) — injects `Authorization: token <token>` on
  outbound HTTPS requests to `api.snyk.io`, `api.us.snyk.io`, `api.eu.snyk.io`,
  `api.au.snyk.io`, and the matching `deeproxy.*.snyk.io` Snyk Code hosts.
- **`snyk-ads-push-key`** (`SNYK_ADS_PUSH_KEY`) — injects `X-Client-Id` (Agent
  Guard) and `X-Push-Key` (Agent Scan) on outbound HTTPS requests to
  `api.snyk.io`, `api.us.snyk.io`, `api.eu.snyk.io`, and `api.au.snyk.io`.

Store the credential you use once on the host (interactively, from stdin, or
via a dynamic secret reference such as 1Password or AWS Secrets Manager):

```bash
sbx secret set snyk
# or from stdin / 1Password:
# printf '%s' "$SNYK_TOKEN" | sbx secret set snyk
# sbx secret set snyk --ref "op://<vault>/<item>/<field>"

# For enterprise Agent Scan / Agent Guard:
sbx secret set snyk-ads-push-key
```

On first launch with the kit, `sbx` prompts once to approve the credential
binding and records your approval in `~/.config/sbx/credentials.yaml` (not the
secret itself). For unattended `--detach` or CI launches, approve interactively
once first or pre-populate `bindings.<service>.apiKey.domains` in
`~/.config/sbx/credentials.yaml`.

Install steps run unconditionally — the binaries are public and need no
credential to install. Requesting `scan` or `guard` without binding its
credential still installs the binary, and the corresponding hooks stay inactive
(logged, not an error) until the secret is stored and the sandbox is recreated.

> [!IMPORTANT]
> **Migrating from `-e SNYK_TOKEN` / `-e SNYK_ADS_PUSH_KEY`:** Remove
> `-e SNYK_TOKEN` and `-e SNYK_ADS_PUSH_KEY` from your `sbx run` commands and
> store them on the host with `sbx secret set snyk` or
> `sbx secret set snyk-ads-push-key` instead. Passing `-e` exposed the real
> credential in the sandbox environment (and in Agent Guard's on-disk hook
> config); with `sbx secret set`, the sandbox only ever sees a placeholder.
> Dependency Firewall users who previously ran
> `sbx secret set-custom --env SNYK_DF_TOKEN` can likewise switch to
> `sbx secret set snyk` (an existing `SNYK_DF_TOKEN` custom secret continues to
> work as an override).

### Default: free-tier Agent Scan

```bash
sbx secret set snyk
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-free"
```

`SNYK_COMPONENTS` defaults to `scan`, so this installs Agent Scan only.

### Agent Scan + Agent Guard

```bash
sbx secret set snyk-ads-push-key
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox" \
  -e SNYK_COMPONENTS=scan,guard
```

Agent Guard hooks install directly, so the identity Agent Guard reports matches Agent Scan's
— both use `docker-sbx:${SANDBOX_NAME}:${SANDBOX_ID}` — from the very first
install.

### All three components

```bash
sbx secret set snyk-ads-push-key
# Optional, to pre-authenticate Studio's Snyk CLI as well:
# sbx secret set snyk
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-all" \
  -e SNYK_COMPONENTS=scan,guard,studio
```

### Studio alone

```bash
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-studio" \
  -e SNYK_COMPONENTS=studio
```

No credential is required to install Studio. If you stored a token with
`sbx secret set snyk`, Studio's Snyk CLI uses it automatically through the
proxy; otherwise authenticate interactively via `snyk_auth`/`snyk auth` inside
the sandbox. Never paste credentials into the agent conversation.

### Dependency Firewall (preview)

Snyk Dependency Firewall checks every package npm, pip and uv request
against the tenant's policy before it installs: known malware is blocked,
and versions inside a cooldown window are held back in favor of the newest
allowed one. Each request appears in Evo under **Application Supply Chain >
Install requests**. Dependency Firewall is an Experimental Preview; the
tenant needs the Application Supply Chain entitlement. Find the tenant ID in
Evo under **Application Supply Chain > Connections**.

Store a Snyk API or service-account token with `sbx secret set snyk`, so the
sandbox only ever sees a placeholder and the `sbx` proxy injects
`Authorization: token <token>` on requests to `api.snyk.io` (and regional Snyk
API hosts):

```bash
printf '%s' "$SNYK_TOKEN" | sbx secret set snyk
# or, from 1Password:
# sbx secret set snyk --ref "op://<vault>/<item>/<field>"
```

Then add `firewall` to `SNYK_COMPONENTS`, pass `SNYK_TENANT_ID`, and deny the
public registries, so packages can only arrive through the firewall:

```bash
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-firewall" \
  -e SNYK_COMPONENTS=scan,firewall \
  -e SNYK_TENANT_ID \
  --deny-network registry.npmjs.org \
  --deny-network registry.yarnpkg.com \
  --deny-network pypi.org \
  --deny-network files.pythonhosted.org
```

The kit writes `~/.npmrc` (registry `.../registry/npm_portable/`) and
exports `PIP_INDEX_URL`, `UV_INDEX_URL` and `UV_DEFAULT_INDEX` (index
`.../registry/pypi/simple/`) in every agent shell. Neither file contains a
secret: both reference `SNYK_TOKEN` (the proxy-managed placeholder), and an
optional `SNYK_DF_TOKEN` custom secret overrides it if set. The firewall hook runs after the kit's own installs, so Agent Scan
and Studio still install from their public sources during setup; the firewall
governs every package the agent installs once the sandbox is running. `SNYK_API` moves the
registry host for other regions, for example `https://api.eu.snyk.io`.

> [!IMPORTANT]
> Without `SNYK_TENANT_ID`, the firewall step skips its configuration and the
> install still reports success. Confirm it ran with
> `sbx exec <sandbox-name> sh -c 'grep -rh snyk-df /var/log/sbx-kits/'`, which
> should print `snyk-df: npm, pip and uv resolve through ...`, not `skipping`.

The deny flags are per sandbox and can only narrow egress, so they are safe
under centralized governance. They are passed at creation rather than declared
by the kit, because a kit-level deny would also apply to sandboxes that do not
select `firewall`.

Check a running sandbox with the live probe:

```bash
cp tests/dependency-firewall-probe.sh /tmp/<workspace>/
sbx exec "<sandbox-name>" bash -lc 'bash /tmp/<workspace>/dependency-firewall-probe.sh'
```

When the sandbox workspace is this repo, run it in place. The workspace keeps
its host path inside the sandbox, so let the host shell expand `$PWD` (a `~`
inside single quotes would expand to `/home/agent` instead):

```bash
sbx exec "<sandbox-name>" bash -lc "bash $PWD/tests/dependency-firewall-probe.sh"
```

System Python in Debian-based agent images is externally managed (PEP 668),
so install Python packages with `uv` or into a virtual environment.

### Regional Snyk API endpoints (`SNYK_API`)

When `SNYK_API` is unset, Agent Scan, Agent Guard, Snyk Studio, and Dependency
Firewall use the US default (`https://api.snyk.io`). For Snyk regional hosting
and data residency, set `SNYK_API` to your region's Snyk API URL from
[Regional hosting and data residency](https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency#regional-urls).
The kit passes it to `guard install --url`, to `scan` `--analysis-url`
(`${SNYK_API}/hidden/mcp-scan/analysis-machine?version=2026-07-10`), and to
Dependency Firewall, and Snyk CLI reads `SNYK_API` directly. Credential
injection is pre-configured for `api.snyk.io`, `api.us.snyk.io`,
`api.eu.snyk.io`, and `api.au.snyk.io` (plus the corresponding
`deeproxy.*.snyk.io` hosts for Snyk Code).

Always set `SNYK_API` explicitly for non-US-01 regions, even when your
`snyk` secret is a regional PAT (`snyk_uat.*` / `snyk_sat.*`): inside the
sandbox `SNYK_TOKEN` holds a placeholder, so Snyk CLI cannot inspect the PAT's
embedded host claim to infer the region.

For example, to use the AU (`SNYK-AU-01`) instance:

```bash
sbx secret set snyk-ads-push-key
sbx run docker.io/sbx/claude:2.1.267 \
  --kit "$PWD" \
  --name "$(hostname)-sandbox" \
  -e SNYK_COMPONENTS=scan,guard \
  -e SNYK_API=https://api.au.snyk.io
```

## Corporate certificates and network access

### Do you even need this?

Check what's actually terminating TLS on the way to Snyk's servers before
assuming either way:

```bash
openssl s_client -connect downloads.snyk.io:443 </dev/null 2>/dev/null | grep -E '^\s*i:' | tail -1
```

A public CA in the output (DigiCert, Amazon, ISRG, etc.) means nothing is
intercepting TLS — skip this section entirely. A corporate proxy name
(Zscaler, Netskope, Palo Alto, ...) means your network is intercepting TLS
and you need to stage its root certificate, below.

### Staging the corporate CA certificate

Pass the root CA's PEM text with `-e SNYK_CORP_CA_PEM` when creating a
sandbox with the published kit — no local kit changes needed. A root CA
is public, not a secret; never pass its private key. One or more PEM
certificates are supported.

**macOS, from the system keychain** (replace `"Zscaler Root CA"` with your
proxy's CA name):

```bash
sbx run docker.io/sbx/claude:2.1.267 --kit snyk/snyk-evo-ads:1.3.0 \
  -e SNYK_CORP_CA_PEM="$(security find-certificate -a -c "Zscaler Root CA" -p /Library/Keychains/System.keychain)"
```

**Linux, from a PEM file**:

```bash
sbx run docker.io/sbx/claude:2.1.267 --kit snyk/snyk-evo-ads:1.3.0 \
  -e SNYK_CORP_CA_PEM="$(cat /path/to/ca.pem)"
```

Add the same flag to any launch command above, including `--kit "$PWD"`.
Certificates are installed at sandbox creation; **recreate an existing
sandbox** to apply changes. The kit splits multi-cert PEM into individual
`.crt` files, normalizes CRLF, updates the system trust store, and extends
Node's CA bundle. Incomplete or non-PEM input fails installation. The
`lifecycle@1` CA install hook explicitly allows `SNYK_CORP_CA_PEM` in its
`env` list; v3 hooks otherwise deny environment variables by default.
Missing certificates warn and continue, but intercepted downloads may fail.

For a local checkout, placing one PEM certificate per `.crt` file in
`files/home/corp-ca/` still works alongside the environment variable.
See the [certificate guide](./files/home/corp-ca/README.md) for format and
validation rules.

### Network allowlist

The kit allows `**.snyk.io` along with the explicit regional `api.*.snyk.io`
and `deeproxy.*.snyk.io` hosts required by `credential@1` validation (covering
`api.snyk.io`, `api.us.snyk.io`, `api.eu.snyk.io`, `api.au.snyk.io`,
`deeproxy.snyk.io`, `deeproxy.us.snyk.io`, `deeproxy.eu.snyk.io`,
`deeproxy.au.snyk.io`, `downloads.snyk.io`, custom `SNYK_API` hosts under
`snyk.io`, and the Dependency Firewall registry), plus `registry.npmjs.org`, `github.com`, and
`release-assets.githubusercontent.com`. Snyk Code (SAST) needs access to
`deeproxy.*.snyk.io`; Agent Scan, Agent Guard, and Studio binaries download from
`github.com`/`release-assets.githubusercontent.com`. Organization policy may
require these domains to be allowed centrally. Kit changes apply when
creating a sandbox; existing sandboxes need their network policy updated or
must be recreated.

## Agent-assisted security reviews

Inside the sandbox, ask the agent:

> Run an Agent Scan security review and summarize the findings for this sandbox.

The kit's instructions explain authentication, binary discovery, and synchronous
results via `--show-analysis-results`. Agent Scan does not require `snyk auth`;
Snyk CLI has separate authentication.

Background results are logged rather than inserted into an existing conversation.
Enterprise background scans can submit asynchronous analysis to Snyk. MCP execution
consent is preserved for interactive scans.

**Known limitation: MCP servers behind the sandbox MCP gateway.** MCP servers
added with `sbx mcp add` / `sbx mcp load` reach the agent through the
sandbox's `mcp-gateway` entry. Agent Scan can't start that gateway (it reports
`X001`), so the tools behind it aren't inspected and those servers don't
appear in Evo. MCP servers and skills configured directly in the agent's own
config are scanned as usual.

## Verification and troubleshooting

```bash
sbx secret ls
sbx kit inspect "$PWD"
sbx exec "<sandbox-name>" sh -c 'sh "$HOME/.snyk-kit/resolve-components.sh"'
sbx exec "<sandbox-name>" sh -c 'cat "$HOME/.snyk/agent-scan-startup.log"'
```

Replace `<sandbox-name>` with the name passed at creation.

`resolve-components.sh` prints `scan=0|1 guard=0|1 studio=0|1 firewall=0|1
auth_mode=enterprise|standalone|none` and fails only if `SNYK_COMPONENTS`
itself is malformed (an unknown component, or a value that resolves to
none). Agent Scan and Agent Guard always share
`~/.local/share/snyk-agent-scan/agent-scan`; Studio's binary is at
`~/.local/share/snyk-studio/snyk-studio-installer`.

| Symptom | Check |
| --- | --- |
| TLS download failure, curl 60/77 | Pass the corporate root PEM with `-e SNYK_CORP_CA_PEM="$(cat /path/to/ca.pem)"` and recreate the sandbox; see [corporate certificates](#staging-the-corporate-ca-certificate) |
| Connection failure, curl 6/7 | DNS, proxy, and organization network policy |
| Sandbox creation fails immediately with a `snyk-ads: ERROR` | `SNYK_COMPONENTS` itself — an unknown component name, or a value that resolves to none (see [Components](#components)) |
| Binary installed but Agent Scan / Agent Guard hooks inactive | Missing host secret or unapproved credential binding — check `sbx secret ls` (`snyk` or `snyk-ads-push-key`) and `~/.config/sbx/credentials.yaml`, then recreate the sandbox |
| No Agent Scan binary | Whether `scan` was actually requested in `SNYK_COMPONENTS` |
| No recurring output | Startup log and sbx version (0.55.0 or later) |
| `npm install` or `pip` gets 401 from `api.snyk.io` with `firewall` selected | Check `sbx secret ls` for `snyk` (or a `SNYK_DF_TOKEN` custom secret) and confirm `api.snyk.io` is approved in `~/.config/sbx/credentials.yaml`; store/approve it and recreate the sandbox |
| 403 `Snyk Malicious Code Defense not enabled for tenant` | The tenant lacks the Application Supply Chain entitlement, or `SNYK_TENANT_ID` points at the wrong tenant |
| npm `ETARGET` or `Blocked … Cooldown policy` | Expected: a policy held back that version; npm resolves the newest allowed one |
