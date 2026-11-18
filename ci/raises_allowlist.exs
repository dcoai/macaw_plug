# The raises macaw_plug keeps, read by ci/raises.exs (#7, dco-tek/macaw/macaw#243,
# spec/00 §5). Each entry names one function that raises, its class and why:
#
#   %{at: {Module, :fun, arity}, class: :bang | :compile | :mix_task | :invariant, reason: "..."}
#
# A raise outside the list fails the check, and so does an entry that matches no raise.
# Prefer answering a value. Each plug's init/1 answers its config!/1, so a pipeline with
# bad options fails where it is built (Plug's convention); the raise is the `!` twin's.
[
  %{
    at: {Macaw.Plug.ClientIp, :config!, 1},
    class: :bang,
    reason:
      "config/1's twin, which init/1 answers: a malformed static trusted_proxies list fails where the pipeline is built"
  },
  %{
    at: {Macaw.Plug.RateLimit, :config!, 1},
    class: :bang,
    reason:
      "config/1's twin, which init/1 answers: a limiter's options written in a host's pipeline"
  },
  %{
    at: {Macaw.Plug.RateLimit, :new!, 2},
    class: :bang,
    reason: "new/2's twin, for a limiter written in a host's code"
  },
  %{
    at: {Macaw.Plug.SecurityHeaders, :config!, 1},
    class: :bang,
    reason:
      "config/1's twin, which init/1 answers: an unknown option or a policy it can't write fails where the pipeline is built"
  },
  %{
    at: {Macaw.Plug.SecurityHeaders, :permissions_policy!, 1},
    class: :bang,
    reason: "permissions_policy/1's twin, for features written in a host's code"
  },
  %{
    at: {Macaw.Plug.SecurityHeaders, :policy!, 2},
    class: :bang,
    reason: "policy/2's twin, for directives written in a host's code"
  }
]
