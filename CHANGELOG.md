# Changelog

## Unreleased

- `Macaw.Plug.RateLimit.Table` takes `:clock` and `:notify`: its sweeps run at the clock given, and each is announced to the pid given as `{Macaw.Plug.RateLimit.Table, :swept, count}`. `sweep/0` now sweeps at the table's clock, through the table process. The table's tests wait on the announcement instead of polling, and read no system clock (#10).
- `Macaw.Plug.SecurityHeaders` builds its policy and headers once, at `init/1`: a response writes the binary `init/1` rendered (with its script hashes joined in where they go) and merges a constant header list, byte for byte what it wrote before, at about half the reductions per response (#15).
- **Behavior change:** `Macaw.Plug.RateLimit`'s default `:client_ip` key counts an IPv6 client by its /64 prefix, so every address in one /64 shares one bucket and the table holds a row per /64 seen; an IPv4 client, or an IPv4-mapped IPv6 one as its IPv4, is counted by its address as before (#16).
- surfex `~> 0.11.0` (dev and test only): `mix surfex.status` reports exactly what it did under 0.10.0; `.surfex.exs` passes 0.11's key validation unchanged (#6).
- CI runs the family's dependency advisories guard (`ci/advisories.exs`, with a reasoned allowlist that defaults empty), so a locked package with a security advisory, or a retired one, fails the pipeline (#4, macaw#214).

## v0.2.0 (2026-10-28)

- The macaw logo in the docs and the README (macaw#175).
- `Macaw.Plug.SecurityHeaders` options, all additive; with none, every header is as before (#1):
  - `csp_mode:` `:enforce` (default), `:report_only` or `:off`;
  - `permissions:` changes Permissions-Policy features by name, and `permissions_policy/1` renders one;
  - `preset: :compatible`, Phoenix's `put_secure_browser_headers` set plus HSTS over https, with every other option on top.
- Script hashes on a policy without `script-src` follow `default-src`, or with neither write none, rather than a `script-src` that forbids every other script.
- **Breaking:** an unknown `Macaw.Plug.SecurityHeaders` option raises at `init/1` instead of being ignored.

## v0.1.4 (2026-10-28)

- The README opens with the early-release notice (macaw#174).

## v0.1.3 (2026-10-28)

- Spec and README links to the public home, `github.com/dcoai/macaw_plug`, and the install snippet from Hex (macaw#171, #173).
- Package metadata for Hex: the public home, the changelog link, the files shipped, and docs with `ex_doc` (macaw_compose#155).

## v0.1.2 (2026-10-27)

- Adopt surfex; fix policy/2's empty script-src; v0.1.2 (part of macaw_compose#65)

## v0.1.1 (2026-10-27)

- macaw_plug 0.1.1: HSTS through headers:, hashes before the plug, dynamic proxy lists never raise

## v0.1.0 (2026-10-26)

- macaw_plug 0.1.0: ClientIp, RateLimit, SecurityHeaders
