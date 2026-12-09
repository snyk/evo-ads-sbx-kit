> [!NOTE]
> <strong>Experimental: Sandbox Kit v3</strong>
>
> This kit uses the experimental [Sandbox Kit specification](https://github.com/docker/sandbox-kit-spec), specifically [v3](https://github.com/docker/sandbox-kit-spec/blob/main/docs/spec/SPEC-v3.md). The format and runtime behavior may change before v3 is stable.

# snyk-evo-ads

A Docker Sandboxes mixin (`kind: mixin`), requiring **sbx 0.55.0 or later**.
The kit installs whichever Snyk components you request — Agent Scan, Agent
Guard, and/or Snyk Studio — directly from their public release channels, and
can route npm, pip and uv through Snyk Dependency Firewall (preview). It
stages optional corporate certificates, installs the requested components,
and runs Agent Scan at startup and after a 15-minute pause between attempts.
There is no dependency on Snyk-internal infrastructure or any tenant-side
configuration: what gets installed is exactly what you ask for.

## Quick Start

Use the published v3 kit with your agent:

```bash
sbx run <agent> --kit snyk/snyk-evo-ads:1.3.0
```

Credentials are supplied explicitly with `-e`: add `-e SNYK_TOKEN` for
free-tier Agent Scan, or `-e SNYK_ADS_PUSH_KEY` for enterprise Agent Scan / Agent Guard.
Select what to install with `-e SNYK_COMPONENTS=scan,guard,studio`, a
comma-separated list of `scan`, `guard`, `studio`, and/or `firewall`; it
defaults to `scan` when omitted. See [Components](#components) for details.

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
├── examples/        # Sample workload and mixin kits using requires / integrates
├── files/home/
│   ├── .snyk-kit/   # Component selection, auth, and download helpers
│   └── corp-ca/     # Optional corporate root certificates
└── tests/           # Offline unit tests, Docker CA trust-store checks, and
                     # the live Dependency Firewall probe
```

## Components

Select what to install with `SNYK_COMPONENTS`, a comma-separated list of
`scan`, `guard`, `studio`, and/or `firewall`. It defaults to `scan` when omitted.

| Component | Credential to activate | Notes |
| --- | --- | --- |
| `scan` (Agent Scan) | `SNYK_TOKEN`, or `SNYK_ADS_PUSH_KEY` | Free-tier with a token, or enterprise upload with a push key |
| `guard` (Agent Guard) | `SNYK_ADS_PUSH_KEY` | `SNYK_TENANT_ID` is optional — Agent Guard only needs it for the interactive push-key-minting flow this kit never uses |
| `studio` (Snyk Studio) | none to install | Optional `SNYK_TOKEN` authenticates its Snyk CLI afterward |
| `firewall` (Snyk Dependency Firewall, preview) | `SNYK_TENANT_ID` and `SNYK_DF_TOKEN` (your Snyk token, passed with `-e` or stored as an sbx custom secret) | Routes npm, pip and uv through the tenant's Snyk registry; see [Dependency Firewall](#dependency-firewall-preview) |

Agent Scan and Agent Guard are the same `agent-scan` binary (downloaded once, from
[github.com/snyk/agent-scan releases](https://github.com/snyk/agent-scan/releases),
SHA-256 verified) and always live at
`~/.local/share/snyk-agent-scan/agent-scan`, in every mode. Studio is a
separate binary from
[github.com/snyk/studio-recipes releases](https://github.com/snyk/studio-recipes/releases),
downloaded and verified the same way.

Credentials are supplied explicitly with `-e`. The kit does not declare
credential defaults or import host variables. Install steps run
unconditionally — the binaries are public and need no credential to
install. Requesting `scan` or `guard` without its credential still installs
the binary, but the corresponding hooks stay inactive (logged, not an
error) until a credential is set and the sandbox is recreated.

`-e SNYK_TOKEN` with no value passes through the value already exported in
your host shell. If the variable isn't exported, nothing reaches the sandbox.
Export it first (`export SNYK_TOKEN=...`, or from a secrets manager such as
`export SNYK_TOKEN="$(op read ...)"`), or pass it explicitly with
`-e SNYK_TOKEN="$SNYK_TOKEN"`. The same applies to `SNYK_ADS_PUSH_KEY`.

### Default: free-tier Agent Scan

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-free" \
  -e SNYK_TOKEN
```

`SNYK_COMPONENTS` defaults to `scan`, so this installs Agent Scan only.

### Agent Scan + Agent Guard

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-sandbox" \
  -e SNYK_COMPONENTS=scan,guard \
  -e SNYK_ADS_PUSH_KEY
```

Agent Guard hooks install directly, so the identity Agent Guard reports matches Agent Scan's
— both use `docker-sbx:${SANDBOX_NAME}:${SANDBOX_ID}` — from the very first
install.

If your Evo MCP Governance policy blocks servers that aren't on your Allowed
MCP Servers list, add the Snyk MCP server that Snyk Studio registers (named
`Snyk`). Otherwise Agent Guard also blocks Studio's own MCP tools, such as
`snyk_code_scan`.

### All three components

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-all" \
  -e SNYK_COMPONENTS=scan,guard,studio \
  -e SNYK_ADS_PUSH_KEY
```

### Studio alone

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-sandbox-studio" \
  -e SNYK_COMPONENTS=studio
```

No credential is required to install Studio. Studio's Snyk CLI can instead
authenticate interactively via `snyk_auth`/`snyk auth` inside the sandbox, or
you can pass `-e SNYK_TOKEN` alongside `SNYK_COMPONENTS=studio` to
pre-authenticate it. Never paste credentials into the agent conversation.

### Dependency Firewall (preview)

Snyk Dependency Firewall checks every package npm, pip and uv request
against the tenant's policy before it installs: known malware is blocked,
and versions inside a cooldown window are held back in favor of the newest
allowed one. Each request appears in Evo under **Application Supply Chain >
Install requests**. Dependency Firewall is in Open Preview and requires an
Evo tenant. Find the tenant ID in Evo under **Application Supply Chain >
Connections**.

Add `firewall` to `SNYK_COMPONENTS`, pass `SNYK_TENANT_ID`, and pass your
Snyk token as `SNYK_DF_TOKEN`. The firewall reads only `SNYK_DF_TOKEN`; it
does not fall back to `SNYK_TOKEN`, so without it npm and pip get 401 from
the tenant registry:

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-$(whoami)-sandbox" \
  -e SNYK_COMPONENTS=scan,guard,studio,firewall \
  -e SNYK_ADS_PUSH_KEY \
  -e SNYK_TOKEN \
  -e SNYK_DF_TOKEN="$SNYK_TOKEN" \
  -e SNYK_TENANT_ID
```

Then deny the public registries for that sandbox, so packages can only arrive
through the firewall. `sbx run` attaches to the agent, so run this from a
second terminal once the sandbox is created:

```bash
sbx policy deny network --sandbox "$(hostname)-$(whoami)-sandbox" \
  registry.npmjs.org,registry.yarnpkg.com,pypi.org,files.pythonhosted.org
```

> [!WARNING]
> Don't pass these hosts with `--deny-network` on `sbx run` when `studio` is
> selected. A deny set at creation also applies while the kit installs, so
> Snyk Studio can't install the Snyk CLI from `registry.npmjs.org`. The install
> step still reports success, but Studio's hooks then report that the Snyk CLI
> isn't installed and nothing is scanned. Denying after creation, as above,
> avoids this.

The deny rules are per sandbox and can only narrow egress, so they are safe
under centralized governance. The kit does not declare them, because a
kit-level deny would also apply to sandboxes that do not select `firewall`.

Passing `-e SNYK_DF_TOKEN` places the real token in the sandbox, where the
agent can read it. To keep it out, store it as an sbx custom secret on the
host before you create the sandbox, then drop the `-e SNYK_DF_TOKEN` line. The
sandbox then only sees a placeholder, and the sbx proxy substitutes the real
token on requests to `api.snyk.io`:

```bash
printf '%s' "$SNYK_TOKEN" | sbx secret set-custom \
  --host api.snyk.io --env SNYK_DF_TOKEN --value-stdin
# or, from 1Password:
# sbx secret set-custom --host api.snyk.io --env SNYK_DF_TOKEN --ref "op://<vault>/<item>/<field>"
```

The kit writes `~/.npmrc` (registry `.../registry/npm_portable/`) and
exports `PIP_INDEX_URL`, `UV_INDEX_URL` and `UV_DEFAULT_INDEX` (index
`.../registry/pypi/simple/`) in every agent shell. Neither file contains the
token: both reference `SNYK_DF_TOKEN`. The firewall hook runs after the kit's
own installs, so Agent Scan and Studio still install from their public sources
during setup; the firewall governs every package the agent installs once the
sandbox is running. `SNYK_API` moves the registry host for other regions, for
example `https://api.eu.snyk.io`.

> [!IMPORTANT]
> Without `SNYK_TENANT_ID`, the firewall step skips its configuration and the
> install still reports success. Confirm it ran with
> `sbx exec <sandbox-name> sh -c 'grep -rh snyk-df /var/log/sbx-kits/'`, which
> should print `snyk-df: npm, pip and uv resolve through ...`, not `skipping`.

Snyk Dependency Firewall must remain the single package registry in the
sandbox. Customer workloads and mixins must not add extra or scoped registries
or modify `~/.npmrc`, `PIP_INDEX_URL`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, or
pip/uv configuration files; internal packages should go through the firewall or
organization policy.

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

When `SNYK_API` is unset, Agent Scan and Agent Guard use the US default
(`https://api.snyk.io`). For Snyk regional hosting and data residency, set
`SNYK_API` to your region's Snyk API URL from
[Regional hosting and data residency](https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency#regional-urls).
The kit passes it to `guard install --url` and to `scan` `--analysis-url`
(`${SNYK_API}/hidden/mcp-scan/analysis-machine?version=2026-07-10`), and the
`**.snyk.io` network allowlist already covers regional `snyk.io` hosts.

For example, to use the AU (`SNYK-AU-01`) instance:

```bash
sbx run claude \
  --kit "$PWD" \
  --name "$(hostname)-sandbox" \
  -e SNYK_COMPONENTS=scan,guard \
  -e SNYK_ADS_PUSH_KEY \
  -e SNYK_API=https://api.au.snyk.io
```

## Composing with custom workload and mixin kits

Starting in `1.3.0`, this mixin declares:

```yaml
provides: ["com.snyk/evo-ads@1.3.0"]
```

In Sandbox Kit v3, composition is a closed-set check and lifecycle hooks run in
dependency order (providers before the kits that require or integrate with
them), never in `--kit` flag order. Declaring `com.snyk/evo-ads` unlocks three
behaviors for platform teams:

> [!NOTE]
> On sbx 0.55.0, a `kind: workload` kit's own **install** hooks run before the
> install hooks of the mixins it requires. Put checks that depend on Snyk being
> installed in a **startup** hook (which runs after every install hook has
> finished), or in a companion mixin that uses `integrates`. Ordering between
> mixins works as described.

- **Enforce that Snyk is present (`requires`)**: a custom `kind: workload` kit
  (or companion mixin) can declare `requires: ["com.snyk/evo-ads"]` — or add a
  version constraint such as `requires: ["com.snyk/evo-ads >= 1.3.0"]` — so
  sandbox creation fails if this mixin is omitted (`requires` checks kit
  presence in the resolved set, not whether credentials or specific
  `SNYK_COMPONENTS` are supplied). See
  [`examples/platform-workload/`](./examples/platform-workload/platform-workload.yaml)
  for a complete workload kit that requires Snyk and, in a foreground `startup`
  hook, verifies that Snyk's post-install baseline is in place (skipping the
  Dependency Firewall check when `firewall` is not selected or `SNYK_TENANT_ID`
  is unset, and blocking subsequent boots if the verified files are later
  modified):

```bash
sbx run "$PWD/examples/platform-workload" --kit "$PWD" -e SNYK_TOKEN
```

  Because `snyk-evo-ads.yaml` declares `integrates: ["claude", "cursor", "codex"]`
  so Agent Guard hooks install after upstream agent settings seeds, a custom
  `kind: workload` kit that itself provides `claude`, `cursor`, or `codex`
  cannot also declare `requires: ["com.snyk/evo-ads"]` (or
  `integrates: ["com.snyk/evo-ads"]`) — doing so forms a `workload <-> mixin`
  dependency cycle under SPEC-v3 §5.3 / §9.5. Instead, put
  `requires: ["com.snyk/evo-ads"]` on a companion mixin, or publish a
  `kind: set` bundle that lists the upstream agent workload (without that
  `requires`) alongside `snyk/snyk-evo-ads`.

- **Order hooks after Snyk when present (`integrates`)**: a standalone mixin
  that should still work without Snyk can declare
  `integrates: ["com.snyk/evo-ads"]`. When composed alone with an agent
  workload, it runs normally; when composed alongside `snyk-evo-ads`, its
  lifecycle hooks are ordered after Snyk's regardless of `--kit` flag order —
  for example to install organization agent rules and Git/Gitleaks `pre-commit`
  hooks and assert that Snyk's binaries and Dependency Firewall configuration
  are intact (with `SNYK_DF_TOKEN` supplied as described in
  [Dependency Firewall](#dependency-firewall-preview); this example omits
  `studio`, so denying the registries at creation is safe here):

```bash
sbx run claude \
  --kit "$PWD/examples/org-agent-policy-mixin" \
  --kit "$PWD" \
  -e SNYK_COMPONENTS=scan,firewall \
  -e SNYK_TENANT_ID \
  --deny-network registry.npmjs.org \
  --deny-network registry.yarnpkg.com \
  --deny-network pypi.org \
  --deny-network files.pythonhosted.org
```

  See [`examples/org-agent-policy-mixin/`](./examples/org-agent-policy-mixin/org-agent-policy-mixin.yaml).
  Custom kits must keep Snyk Dependency Firewall as the single package registry:
  do not add registries or modify `~/.npmrc`, `PIP_INDEX_URL`, or pip/uv
  configuration files; route internal packages through the firewall or
  organization policy instead.

- **Reject duplicate copies**: v3 allows at most one provider per capability
  name, so accidentally combining two copies of this mixin from `1.3.0` or
  later (for example, passing `--kit snyk/snyk-evo-ads` on top of a
  `kind: set` that already bundles it) fails resolution immediately instead of
  running setup twice. Older copies, including the legacy `sbx/snyk-evo-ads`
  and `sbx/snyk-evo-ads-kit` listings, don't declare `provides` and are not
  caught: don't combine them with this kit, because their files overwrite this
  kit's and setup fails.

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
sbx run claude --kit snyk/snyk-evo-ads:1.3.0 \
  -e SNYK_CORP_CA_PEM="$(security find-certificate -a -c "Zscaler Root CA" -p /Library/Keychains/System.keychain)" \
  -e SNYK_TOKEN
```

**Linux, from a PEM file**:

```bash
sbx run claude --kit snyk/snyk-evo-ads:1.3.0 \
  -e SNYK_CORP_CA_PEM="$(cat /path/to/ca.pem)" \
  -e SNYK_TOKEN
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

The kit allows `**.snyk.io` (any host under `snyk.io`, any subdomain depth —
covers `api.snyk.io`, `deeproxy.snyk.io`, `downloads.snyk.io`, and a custom
`SNYK_API` host and the Dependency Firewall registry), plus `registry.npmjs.org`, `github.com`, and
`release-assets.githubusercontent.com`. Snyk Code (SAST) needs access to
`deeproxy.snyk.io`; Agent Scan, Agent Guard, and Studio binaries download from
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
sbx kit inspect ./snyk-evo-ads/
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
| Binary installed but Agent Scan / Agent Guard hooks inactive | Missing credential for that component — install logs say so; set it and recreate the sandbox |
| No Agent Scan binary | Whether `scan` was actually requested in `SNYK_COMPONENTS` |
| No recurring output | Startup log, `flock` (`util-linux`) on the base image, and sbx version |
| `npm install` or `pip` gets 401 from `api.snyk.io` with `firewall` selected | `SNYK_DF_TOKEN` isn't set: pass `-e SNYK_DF_TOKEN="$SNYK_TOKEN"`, or, if you use the custom secret, check that `sbx secret ls` lists `api.snyk.io`; then recreate the sandbox |
| 403 `Snyk Malicious Code Defense not enabled for tenant` | The tenant doesn't have Evo access, or `SNYK_TENANT_ID` points at the wrong tenant |
| npm `ETARGET` or `Blocked … Cooldown policy` | Expected: a policy held back that version; npm resolves the newest allowed one |
| Studio's hooks say the Snyk CLI isn't installed | The public npm registry was denied at creation (`--deny-network registry.npmjs.org`), so Studio couldn't install the CLI; recreate the sandbox without it and deny the registries afterwards with `sbx policy deny network --sandbox` (see [Dependency Firewall](#dependency-firewall-preview)) |
| `sbx` asks to create a workspace directory named after a flag | A double hyphen became an em dash (`—`), usually from autocorrect when pasting; retype it as `--` |
| The firewall probe reports `FAIL SNYK_DF_TOKEN looks like a real token` | Expected when the token was passed with `-e`; the other checks still apply. Use the custom secret to keep the real token out of the sandbox |
