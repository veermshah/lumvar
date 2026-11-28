# Lumvar in CI

Lumvar's compiler proves that untrusted text cannot choose privileged actions and
that secret data cannot reach egress tools. This page turns that proof into a
pull request gate: findings show up in GitHub code scanning, the job summary
says what a change made riskier, and the build fails when it should.

The commands below use the current binary name, `veer`.

## The GitHub Action

Copy this into `.github/workflows/lumvar.yml` in your repository:

```yaml
name: Lumvar audit
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # upload results to code scanning

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: veermshah/veer@main          # pin a commit SHA for reproducible builds
        with:
          paths: agents                    # files or directories, space separated
          version: latest                  # or a release such as 0.2.0
          baseline-ref: ${{ github.event.pull_request.base.sha }}
          fail-on-new: true
```

What it does:

1. Installs `veer` from the public releases at
   [veermshah/veer-site](https://github.com/veermshah/veer-site/releases) with the
   release's shell installer (`veer-cli-installer.sh`).
2. Runs `veer audit --format sarif` on `paths` and uploads the result with
   `github/codeql-action/upload-sarif@v3`. Information-flow findings (V0400 to
   V0429) carry a `security-severity`, so code scanning ranks them as security
   alerts and annotates the lines in the pull request.
3. When `baseline-ref` is set (it is empty on `push`), checks out that commit in a
   temporary worktree, audits the same paths there, and writes a Markdown diff to
   the job summary: new sinks reachable from untrusted or secret data, new
   `endorse` or `declassify` sites, endorsed bits that grew, and new violations.
4. Fails the job on compile errors or violations (`fail-on-violations`, default
   `true`) and, with `fail-on-new`, when the change is riskier than the base.

| input | default | meaning |
|---|---|---|
| `paths` | `.` | Files or directories to audit. Directories are searched recursively for `*.veer`, skipping hidden directories, `target` and `node_modules`. Paths cannot contain spaces. |
| `version` | `latest` | Compiler version to install. |
| `baseline-ref` | empty | Commit or ref to compare against. If the paths do not exist there yet, everything counts as new. |
| `fail-on-new` | `true` | Fail when the change is riskier than `baseline-ref`. |
| `fail-on-violations` | `true` | Fail on any error or violation, including ones the base branch already had. Set to `false` to adopt the gate in a repository with existing findings and rely on `fail-on-new`. |
| `upload-sarif` | `true` | Upload to code scanning. Needs `security-events: write`; pull requests from forks get a read-only token, so set this to `false` there or run the upload in a separate trusted workflow. |
| `category` | `lumvar` | SARIF category. |

Outputs: `exit-code`, `sarif-file`, and `riskier` (`true`, `false`, or empty
without `baseline-ref`).

The action needs `bash`, `curl`, `git` and `jq`, which every GitHub-hosted Linux
and macOS runner has. Windows runners are not supported by the shell installer.

If the action's repository is not visible to yours, copy `action.yml` into your
repository as `.github/actions/lumvar-audit/action.yml` and use
`uses: ./.github/actions/lumvar-audit` instead.

## Without the action

The CLI is enough for any CI system:

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/veermshah/veer-site/releases/latest/download/veer-cli-installer.sh | sh
veer check agents                                # compile, plan, prove budgets
veer audit agents --format sarif > lumvar.sarif  # for any SARIF viewer
veer audit agents --format json > audit.json     # includes the certificate
```

To gate on regressions, keep the base branch's audit and compare:

```sh
git worktree add ../base origin/main
(cd ../base && veer audit agents --format json > /tmp/base.json)
veer audit agents --baseline /tmp/base.json --format markdown > comment.md
veer audit agents --baseline /tmp/base.json --fail-on-new
```

Run both audits from the same relative directory so files are matched by name.

## Output formats

`veer check` and `veer audit` take `--format human|json|sarif`; `veer audit` also
takes `markdown`. `--json` still works as a shorthand for `--format json`.
Both commands accept several files and directories and print one aggregated
result.

Every diagnostic in JSON has `file`, `code`, `severity`, `title`, `message`,
`start_line`, `start_column`, `end_line`, `end_column` (1-based; columns count
Unicode code points; the end column is exclusive), `labels` (each with the same
position fields and a `message`), `notes`, `help`, and `docs_url`.

SARIF output is version 2.1.0 with one run. Its rules come from the compiler's
code registry, each with a `helpUri` to the code's documentation page.

## The audit certificate

`veer audit --format json` includes a `certificate` object that records what was
proved, so it can be archived next to a release or signed:

| field | contents |
|---|---|
| `format` | certificate format version (currently 1) |
| `compiler` | `name` and `version` of the compiler that produced it |
| `verdict` | `pass` or `fail` |
| `sources` | every audited file with the `sha256` of its contents |
| `functions` | each audited function with its endorsed bits and `@budget(endorse = ...)` |
| `sinks` | every `@privileged` and `@egress` tool call: tool, kind, file, line, column, whether it is safe, and `reachable_from` |
| `casts` | every `endorse` and `declassify` site: file, line, column, number of values, bits, runs, total bits |
| `violations` | every error with its code, message and position |

The certificate is deterministic: no timestamps, stable ordering, sorted keys.
The same sources and compiler version produce the same bytes.

`reachable_from` is a conservative over-approximation. A sink is reachable from
untrusted data when untrusted data reaches its arguments or the decision to
call it, or when its function reads untrusted data and the sink is privileged
(the data may steer it through `endorse`). The same holds for secret data and
egress sinks (through `declassify`).

## What counts as riskier

`--baseline FILE` takes a previous `veer audit --format json` output (or a bare
certificate). Items are matched by file, function and tool or kind rather than
by line, so moving code around does not count. The diff reports:

- **new sinks**: a privileged or egress call the baseline did not have that is
  reachable from untrusted or secret data, or an existing one whose reach grew;
- **new casts**: a new `endorse` or `declassify` site;
- **grown endorsements**: a function whose total endorsed bits increased;
- **new violations**: an error the baseline did not have.

New sinks that only trusted, public data can reach are listed but do not count.
`--fail-on-new` exits 1 if anything counts.

## Exit codes

| code | meaning |
|---|---|
| 0 | success: no errors, no violations, and with `--fail-on-new` nothing riskier than the baseline |
| 1 | compile errors, information-flow violations, or new risk under `--fail-on-new` |
| 2 | usage or I/O error: bad arguments, unreadable file, malformed baseline |
| 3 | runtime error while running a program (`veer run`) |

`veer --help` prints the same table.
