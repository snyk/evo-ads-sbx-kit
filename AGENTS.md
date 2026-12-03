# Project agent memory

- Build the v3 kit with
  `docker buildx build . -f snyk-evo-ads.yaml --output type=cacheonly`;
  lifecycle hooks must declare every input environment variable in `env`.
  Run offline unit tests with
  `python3 -m unittest discover -s tests -v`.
- For real v3 launches (sbx 0.55.0 or later), store secrets on the host with
  `sbx secret set snyk` or `sbx secret set snyk-ads-push-key` and run
  `sbx run docker.io/sbx/claude:2.1.267 --kit "$PWD" --detach`.
  Older sbx releases lack approved-destination enforcement on injected
  credentials or reject `sbx/claude` (`agent "claude" is already registered`),
  and sbx rejects the literal `--kit .`, so use the absolute path.
- For a live Dependency Firewall check, copy
  `tests/dependency-firewall-probe.sh` into the sandbox workspace and run it
  with `sbx exec` (`sbx cp` leaves the file unreadable to the agent user).
- For real CA trust-store checks without sbx credentials, run
  `python3 tests/corp_ca_container.py` (Docker and the local shell sandbox
  template required; see the script).

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
