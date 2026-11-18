# 00 — Overview {#plug-overview}

<!-- surfex: class orientation -->

## 1. What macaw_plug holds {#plug-holds}

<!-- surfex: class orientation -->

`macaw_plug` is a host library: request-level guards that every deployable Macaw-family application used to write for itself, three different ways, implemented once (macaw_compose#34). It holds:
- **the client's address behind trusted proxies:** `Macaw.Plug.ClientIp`, over the address and CIDR handling of `Macaw.Plug.Ip` ([01](01-client-ip.md));
- **rate limiting:** `Macaw.Plug.RateLimit`, a generic cell rate algorithm (GCRA) in ETS, as a function and as a plug, with `Macaw.Plug.RateLimit.Table` owning and sweeping its table ([02](02-rate-limit.md));
- **security headers:** `Macaw.Plug.SecurityHeaders`, a closed Content-Security-Policy, per-response script hashes, the standard headers and a Permissions-Policy by feature, with a Phoenix-compatible preset and a report-only mode to step into it ([03](03-security-headers.md)).

It does not hold an authentication throttle. A request rate per key and exponential backoff after failures are different policies, so the throttle stays in `macaw_auth`, which uses `Macaw.Plug.ClientIp` for its per-address key (macaw_compose#34, owner decision).

## 2. Dependencies {#plug-dependencies}

<!-- surfex: class orientation -->

- **Runtime:** `plug` and `telemetry` (which `plug` itself depends on). No Phoenix, Ecto or JSON library (macaw_compose#34).
- **Test only:** `stream_data`, for the property tests.
- **Elixir** 1.18 or newer; the `:logger` application.

A host uses `macaw_plug` alone or beside `macaw_host` and `macaw_auth`; none of the composition libraries (`macaw_layers`, `macaw_data`, `macaw_compose`, `macaw_live`) depends on it ([macaw_compose 00 §4](https://github.com/dcoai/macaw/blob/main/spec/00-overview.md#overview-packaging)). It is released by git tag (v0.1.2).

## 3. Defaults are closed {#plug-closed}

<!-- surfex: class orientation -->

Every option that grants trust or loosens a policy defaults to granting nothing, and a host widens it only by naming what it widens, so every loosening is visible in the host's code:
- **trusted proxies default to none** ([01 §3](01-client-ip.md#plug-client-ip-config)): behind an undeclared proxy every client looks like the proxy, which is wrong but never spoofable;
- **the default policy is closed** ([03 §1](03-security-headers.md#plug-headers-policy)): everything from the app's own origin, nothing inline, nothing evaluated, nothing framed;
- **a directive changes only by naming it** ([03 §2](03-security-headers.md#plug-headers-overrides)), and an inline script is allowed only by its hash, never by `'unsafe-inline'`;
- **a browser feature changes only by naming it** ([03 §9](03-security-headers.md#plug-headers-permissions)), and the milder starting points, the compatible preset and a report-only or absent policy ([03 §7–§8](03-security-headers.md#plug-headers-preset)), are options a host names, never defaults;
- **a rate limiter has no default rate:** `rate:` is required ([02 §2](02-rate-limit.md#plug-rate-new)).

## 4. Where the plugs go {#plug-pipeline}

<!-- surfex: class orientation -->

`Macaw.Plug.ClientIp` runs first, so everything after it (logging, `Macaw.Plug.RateLimit` keyed by address, `macaw_auth`'s throttle) reads the client's address from `conn.remote_ip`:

```elixir
plug Macaw.Plug.ClientIp, trusted_proxies: ["10.0.0.0/8"]
plug Macaw.Plug.RateLimit, id: :site, rate: {10, :second}, burst: 50
plug Macaw.Plug.SecurityHeaders
```

`Macaw.Plug.RateLimit.Table` is started once in the host's supervision tree before any limiter is checked ([02 §5](02-rate-limit.md#plug-rate-table)). `Macaw.Plug.SecurityHeaders` replaces Phoenix's `put_secure_browser_headers`.

## 5. Errors are values {#plug-errors}

A failure is answered as a value, so a caller decides what it means and a host never crashes because an option, a request or a source was wrong (#7, dco-tek/macaw/macaw#243):
- **every public function that can fail on its input** (an option, a setting, a request, a source's answer) answers `{:ok, value}` or `{:error, faults}`, or `:ok`. A fault is `Macaw.Plug.Fault.t()`, `{path, reason, words}`: where it is (`[:csp, 2]`), an atom to match (`:unknown_option`, `:required`, `:invalid`), and the sentence a person reads. Every fault is answered, not the first;
- **a function raises only as the `!` twin** of a value-answering function of the same name and arity: each plug's `config!/1` beside its `config/1`, `Macaw.Plug.RateLimit.new!/2`, `Macaw.Plug.SecurityHeaders.policy!/2` and `permissions_policy!/1`. The twin raises `ArgumentError` with the faults' words, one per line (`Macaw.Plug.Fault.message/1`), exactly where the value form answers an error;
- **a plug's `init/1` answers its `config!/1`:** Plug runs `init/1` where the pipeline is built (at compile time, for a compiled pipeline), so bad options fail there, naming every fault, and never on a request;
- **nothing raises on input a request or a source controls,** implicit raises included: an `X-Forwarded-For` header of any bytes ([01 §1.1](01-client-ip.md#plug-ip-parse)), a dynamic proxy list answering any term ([01 §3](01-client-ip.md#plug-client-ip-config)), an option `config/1` accepted, which Plug would refuse on a response (a line break in a header, [03 §6](03-security-headers.md#plug-headers-standard));
- **a callback a host supplies may raise** (`:key`, `:on_limit` and `:now` in `Macaw.Plug.RateLimit`, a dynamic proxy list's function). The plug doesn't catch it: a raise is never caught with `try`/`rescue`.

What still raises, and why it isn't input: `Macaw.Plug.RateLimit.check/3` without the table running ([02 §3](02-rate-limit.md#plug-rate-check)), which is the host's supervision tree; and a function given an argument outside its declared type (a non-binary script body), which is code calling it wrongly.

**The guard:** `ci/raises.exs`, the family's copy, fails CI on any `raise`, `throw` or `exit` in `lib/` that `ci/raises_allowlist.exs` doesn't list with its class and reason, and on an entry that matches no raise. Here every entry is a `!` twin (class `:bang`).

```test:errors-config-values
property: each plug's config/1, over generated malformed options, answers {:ok, config} or {:error, faults} with every fault a {path, reason, words}, and never raises; config!/1 raises ArgumentError with Fault.message(faults) exactly where config/1 answers {:error, faults}
```

```test:errors-request-input
property: ClientIp.call/2 behind a trusted proxy, over generated X-Forwarded-For bytes and dynamic proxy-list answers of any term, never raises and sets remote_ip to an address
```

```test:errors-value-twins
RateLimit.new/2, SecurityHeaders.policy/2 and permissions_policy/1 answer {:error, faults} at the right paths where new!/2, policy!/2 and permissions_policy!/1 raise ArgumentError with those faults' words, and answer {:ok, value} where the twin answers value
```

## 6. Vendored CI scripts {#plug-vendored}

**The family's CI scripts are vendored, and a drifted copy fails** (#8, as macaw_layers#38 and macaw_data#165). `ci/advisories.exs`, `ci/raises.exs`, `ci/release_guard.exs`, `ci/rules.exs`, `ci/spec_links.exs` and `ci/stress.exs` are copied byte for byte from claude-tools' `macaw_ci/`, the family's reference, because CI can't reach it. A copy drifts two ways, and each is caught where it can be seen:
- **edited here:** `ci/vendored_manifest.exs` holds each copy's SHA-256 as vendored, and CI's `vendored` job (`elixir ci/vendored.exs`) fails on a listed copy that is missing or differs from its hash, and on a manifest that lists none;
- **left behind:** a reference that moved on is seen only where the reference is, so `mix hex.publish` first runs `elixir ci/vendored.exs --reference` (the reference at `$MACAW_CI_REFERENCE`, else `~/Projects/claude-tools/macaw_ci`, resolved by the script, never written in `mix.exs`), before the release guard. A family script not vendored, a vendored one the family dropped and a copy unlike the reference's each stop the release, naming the file, and so does a reference that isn't there: never a skipped check.

`elixir ci/vendored.exs --vendor` copies the reference in and rewrites the manifest, so the manifest is never edited by hand. `ci/vendored.exs` is macaw_data's script, copied here, not a family copy.

```test:plug-vendored-checks
this library's copies are the ones its manifest names and the manifest lists every family script; --vendor writes copies and a manifest both checks pass; an edited copy, a missing one and an empty manifest fail in CI; at a release a reference that moved on, gained a script or dropped one fails, and an absent reference fails
```
