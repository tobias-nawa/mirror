# Tests and coverage

```sh
just test                  # all tests
just test-race             # the same with the race detector (needs a C compiler)
just coverage origin/main  # tests, the coverage floor, and coverage of your changed lines
just fuzz 60               # every fuzz target for 60 seconds
just ready                 # lint, tests, and coverage: before every pull request
```

## Rules

| Rule | Checked by |
|---|---|
| A new feature has tests. A bug fix has a test that fails without the fix. | review; the pull request template asks for it |
| Total statement coverage does not fall below the floor in `tools/coverage-floor.txt`. | gate `coverage`, CI job `coverage` |
| The floor only goes up. When the total is 1.5 points or more above it, the gate prints the new value to commit. | gate `coverage` |
| At least 80% of the new and changed statements of a pull request are run by a test. | gate `coverage` with a base ref |
| No test or gate is weakened to get a change through. | review |
| The tests pass on Linux, macOS, and Windows, and on Linux with the race detector. | CI job `test` |

The floor guards the whole code base; the 80% rule guards the new code, which a total over many lines would hide.
Both count statements, as `go test -cover` does. Test files do not count as code to cover.

## Writing tests

- Table tests: one slice of cases with a name, the input, and what is expected. A new case is one line.
- Every check has at least one case that must fail. A gate or a policy that is only tested with good input is not
  tested.
- Tests use `t.TempDir()` and never the real home directory, the network, or a fixed port. A test that needs a
  server starts one on a free port with `net/http/httptest`.
- Input that a gate would reject (non-ASCII text, a home path, a task marker) is built from pieces in the test, so
  the test file itself passes the gates.
- Test data that must stay byte for byte goes under a `testdata/` folder. The gates skip those folders.
- A parser of upstream input gets a fuzz target (`func FuzzName(f *testing.F)`); `just fuzz` finds and runs them all.

## The race detector and cgo

The binary is built with `CGO_ENABLED=0`. The race detector needs cgo, so `just test-race` and the CI step build only
the test binaries with it. Nothing that ships is linked against C.
