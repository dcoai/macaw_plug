# Changelog

## Unreleased

- **The weekly stress job runs on an image without `ps`, and every branch pipeline runs its self-test** (#27, #26, dco-tek/macaw/macaw_data#420). `ci/stress.exs`, re-vendored from the family reference, tells a run's pid from `/proc/PID`, else `ps`, else reports that it can't, never crashing; the `stress-self-test` job runs `elixir ci/stress.exs --self-test` on the stress job's image in every branch pipeline.
- **Faster: `Macaw.Plug.ClientIp` checks proxies against CIDRs compiled at `init/1`** (#24, #25, spec/01 §1.4, §3). Each check built its mask and turned both the address and the network into integers, for every CIDR on every request. `Macaw.Plug.Ip.compile/1` now turns a CIDR into a block, `{family, masked_network, mask}`, and `config/1` compiles a static list once, so a request turns each address into an integer once and checks each proxy with one `band` and one compare. `Macaw.Plug.Ip.in_any?/2` takes blocks as well as CIDRs, and `Macaw.Plug.Ip.block?/1` tells a well-formed block. New `Macaw.Plug.ClientIp.compile/1` compiles a trusted-proxy list, answering config's faults for a bad entry, so a host's dynamic `:trusted_proxies` function can answer blocks it compiled once; a raw answer is still parsed and compiled on every call, and nothing is remembered across requests. A property holds every decision to the old membership, over generated addresses and CIDRs of both families. Counted 2026-11-18 in reductions per request, ten trusted CIDRs and a trusted peer forwarding through one trusted hop: static 1,423 before and 299 after; a raw dynamic answer 2,513 and 1,493; a dynamic answer of blocks 395. The static config now holds blocks, which breaks code matching `{:static, cidrs}`.
- `mix hex.publish` first runs the family's drift check, `elixir ci/vendored.exs --reference`, so a vendored CI script edited here, missing or behind claude-tools' `macaw_ci/` stops a release, naming the file; CI's `vendored` job checks every copy against `ci/vendored_manifest.exs`. `ci/rules.exs` is re-vendored to the family's current copy (#8).
- **Breaking: errors are values** (spec/00 §5, #7). A public function that can fail on its input answers `{:ok, value}` or `{:error, faults}`, every fault a `Macaw.Plug.Fault` `{path, reason, words}`, and raises only as its `!` twin:
  - `Macaw.Plug.RateLimit.new/2` answers `{:ok, limiter}` or `{:error, faults}`; `new!/2` is the old raising form (a missing `rate:` is now an `ArgumentError`, not a `KeyError`);
  - `Macaw.Plug.SecurityHeaders.policy/2` and `permissions_policy/1` answer `{:ok, string}` or `{:error, faults}`; `policy!/2` and `permissions_policy!/1` answer the string;
  - each plug has `config/1`, its options as a value, and `config!/1`, which `init/1` answers: bad options still fail where the pipeline is built, now naming every fault (a missing `:id` is an `ArgumentError`, not a `KeyError`);
  - options that used to fail on every response now fail at `config/1`: a `RateLimit` `:key`, `:on_limit` or `:now` of the wrong shape, a `SecurityHeaders` header name not lower-case, a value that is not a string, or a line break in a header, directive or `hsts:`;
  - nothing raises on what a request or a source controls: an `X-Forwarded-For` of any bytes (it raised on one that isn't UTF-8 behind a trusted proxy), a dynamic proxy list answering a non-list or a malformed `{address, prefix}` (dropped and reported, as a malformed string was).
- CI runs the family's raise guard (`ci/raises.exs`): a `raise`, `throw` or `exit` in `lib/` outside `ci/raises_allowlist.exs`, whose every entry is a `!` twin, fails the pipeline (#7, macaw#243).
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
