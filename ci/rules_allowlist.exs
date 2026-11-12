# The uses of a call spec/00 §4.4 bans that . keeps, read by ci/rules.exs
# (dco-tek/macaw/macaw#280). Each use names the file, the call, how many sites it allows,
# and why; a test_code entry names a file under lib/ that is test code that ships:
#
#   %{file: "test/x_test.exs", call: "Process.sleep", count: 1, reason: "..."}
#   %{test_code: "lib/x/conformance.ex", reason: "..."}
#
# More or fewer sites than `count` fail the check, so the list shrinks as uses go.
[
  %{
    file: "test/macaw/plug/rate_limit/table_test.exs",
    call: "System.monotonic_time",
    count: 2,
    reason:
      "reads the table's clock to place rows relative to its now: a clock reading, not a timing; goes when the table takes an injected clock (macaw#316)"
  },
  %{
    file: "test/macaw/plug/rate_limit/table_test.exs",
    call: "Process.sleep",
    count: 1,
    reason:
      "polls the self-sweeping table every 10 ms, at most 100 times, since its sweep runs on a timer no test can message; to remove with a sweep notification or an injected tick (macaw#316)"
  }
]
