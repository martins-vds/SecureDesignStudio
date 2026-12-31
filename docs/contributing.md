# Contributing and local validation

[Home](../README.md) → [Architecture](architecture.md) → Contributing

SecureDesignStudio uses TypeScript, React, Vite and Node's built-in test runner.
Use Node 24 LTS (`.nvmrc`), npm and an installed Microsoft Edge or Google Chrome
browser for browser tests. They use Edge by default; on macOS and Linux set
`SDS_TEST_BROWSER_CHANNEL=chrome`. The tests never download a browser.
CI runs blocking browser checks on Windows, macOS and Linux x64. Linux ARM's
hosted image has no supported preinstalled Chrome/Edge channel; its required
build, runtime and launcher checks do not establish browser coverage.
Ordinary editing/building requires no cloud credentials or agent tooling.

## Development

Run `npm ci` for a fresh checkout, then `npm run dev`. The frontend binds
strictly to `http://localhost:5173/`; it does not start an API or enable
collaboration. Do not stop another user's listener or silently choose a new
port. The optional AI workflow is separate; see
[advanced configuration](advanced-configuration.md).

For an overview of the components, data model and design decisions, start
with [architecture and design](architecture.md); [use cases](use-cases.md)
maps each workflow to its source and tests.

Before changing behavior, inspect the current source and existing tests.
Preserve stable IDs, scenario ownership, saved definitions, old-file
compatibility and one-step Undo. Keep private data, credentials and real
customer/service exports out of fixtures.

## Check a change

| Surface | Command |
|---|---|
| Documentation only | Check links, anchors, examples and implementation claims; parse changed Mermaid diagrams. No unrelated runtime build is needed. |
| Frontend runtime, dependencies or build configuration | `npm run build` (typecheck, normal and standalone output) |
| Model, import/export, catalogs or pure helpers | `npm run test:runtime` |
| UI and current application behavior | `npm run test:browser` (regression and automated usability union) |
| Browser runner | `npm run test:browser:unit` plus the browser union |
| Optional library behavior | `npm run test:libraries:browser`; configured production checks as described in the browser guide |
| API implementation | `npm --prefix api run build`, plus relevant frontend/request-contract checks |
| Standalone persistence | `npm run test:authentication:production` after building |
| Service configuration | The explicit configuration matrix in the browser guide and `service-build.json` verification |

`test:runtime` is the agent-independent pure application suite. In the public
package, `test:authentication` is an alias for it. Companion integrations have
their own test command and are not required to run shared runtime tests.
There is no generic `npm test` or lint script.

## Local static suite

The local suite checks ESLint, both TypeScript projects, CodeQL, ShellCheck,
PSScriptAnalyzer, actionlint, Gitleaks, npm audits and the public package-source
guard. It does not replace the build, runtime tests or browser tests, and it is
also run as separate pull-request checks in GitHub Actions. Existing findings
fail their respective checks; the checks do not change branch protection.

Run all checks from the repository root:

```bash
bash scripts/static-suite.sh
```

```powershell
./scripts/static-suite.ps1
```

Alternatively, pass the absolute path to either script. Select one or more
checks by repeating `--tool`; a selection runs only those checks:

```bash
bash scripts/static-suite.sh --tool lint --tool codeql
bash scripts/static-suite.sh --tool secrets --history
```

The PowerShell entry point accepts the same arguments. Names are `lint`,
`typecheck`, `codeql`, `shellcheck`, `powershell`, `actionlint`, `secrets`,
`audit`, and `sources`. `--help` lists the options. `--history` adds a scan
of all Git refs available locally to the secrets check; it cannot reveal
history absent from a shallow clone. Without it, secrets scanning examines
tracked working-tree files, including staged additions and unstaged edits,
but not untracked or ignored files. Symlinked tracked paths cause an error.

Node, npm and Git are required. Install project dependencies with
`npm ci --ignore-scripts` at the root and in `api`, or explicitly pass `--bootstrap`
to perform both installs before the selected checks. Bootstrap replaces the
existing `node_modules` directories and uses the configured npm registry; it
does not install the external tools. Install these separately and put them on
`PATH`:

- The [CodeQL bundle](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli);
  check the [applicable license](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli)
  before use. The security-and-quality suite includes the extended security
  suite. The scan analyzes the local source tree, potentially including
  untracked source files. `scripts/codeql-config.yml` excludes generated
  output, dependencies, and known local configuration directories.
- [ShellCheck](https://www.shellcheck.net/), [PowerShell and PSScriptAnalyzer](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/overview),
  [actionlint](https://github.com/rhysd/actionlint), and
  [Gitleaks](https://github.com/gitleaks/gitleaks). PSScriptAnalyzer must
  be discoverable by `pwsh`, including on Windows.

The runner does not install or update external tools, elevate privileges,
accept licenses, or upload results. Missing tools fail the selected check.
All selected checks run even when another fails; the summary distinguishes
findings, missing tools and execution errors, and any failure returns nonzero.
CodeQL findings fail regardless of the analyzer's exit code. Temporary
databases and secrets-scan snapshots are removed after the run. CodeQL SARIF
is retained in a new OS temporary directory, whose path is printed; it can
contain source-derived sensitive data, so protect and delete it when finished.
Gitleaks reports rule, file and line without printing the secret.
CodeQL uses one thread and a 4096 MB memory target. Set `SDS_CODEQL_RAM_MB`
to a larger whole number if needed; the minimum accepted value is 2048.
PR runs upload CodeQL SARIF as an Actions artifact retained for seven days;
repository Actions artifact access applies. PR secrets checks scan the tracked
checkout, not Git history.

The audit contacts the configured npm registry and sends dependency metadata.
Like CI, it checks frontend development and production dependencies and API
production dependencies, fails on high/critical findings, and applies CI's
frontend withdrawn-advisory exception. Keep that exception aligned with
`.github/workflows/ci.yml`. ESLint 9 is pinned for the project's Node 22.12
minimum; it is no longer upstream-supported and should be upgraded when that
minimum can be raised to a version supported by ESLint 10.

Public source releases use registry-neutral root/API lockfiles: exact versions
and integrity remain pinned, but registry `resolved` locators are omitted.
Before installing or releasing a public checkout, run
`node scripts/check-public-package-sources.mjs` (no installed dependencies
required). It rejects hardcoded locators and drift in package-level runtime
attribution.

When updating public dependency locks, use npm's
[`--omit-lockfile-registry-resolved`](https://docs.npmjs.com/cli/v11/using-npm/config#omit-lockfile-registry-resolved)
option and rerun the guard. Keep your approved configured registry; do not
rewrite its host or bypass corporate package policy. npm resolves the pinned
packages through that registry and verifies their integrity. Runtime notices
use canonical upstream package identities for attribution, not download
authorization; pinned license-source URLs and license text remain unchanged.

The `ws` override pins the frontend's transitive WebSocket dependency to
8.23.1, and Vite is pinned to 8.3.7 for their security fixes. The lockfile
also resolves a patched `shell-quote` (dev-only, through `concurrently`),
and CI's `npm audit` fails on any new high-severity advisory.
Standalone builds use `scripts/vite-build.mjs BUILD_SINGLE_FILE=1` instead
of `cross-env`. The launcher accepts only that flag, preserves the build
environment, and starts the local Vite CLI directly with the current Node
executable and no shell. Use Node 24 LTS and the documented npm commands;
the launcher does not add another product mode.
Standalone HTML uses
the repository-owned `scripts/single-file-build.mjs` inliner rather than
`vite-plugin-singlefile`, removing its unpatched `braces` dependency chain.
The Vite 8 inliner embeds all emitted scripts/styles and fails if any emitted
script/style is left unembedded. The dependency-notices tests cover inlining,
literal closing-tag escaping and missing-resource failures. Selective
glob-based inlining is intentionally not supported.

See the [browser guide](../tests/browser/README.md) for exact coverage,
configuration-specific production tests, test fixtures and output paths.
Run browser suites serially; they own and stop only their own server.
Assistant production navigation tests require an explicitly configured
same-origin endpoint and intercept responses rather than calling a live API.
Restore the intended service configuration after testing.

## Review and release boundaries

Record the source/target commits, dirty input, commands and exit codes,
selected service/library configuration, and artifact hashes. Missing, failing,
skipped or stale required checks cannot count as passing. Review test,
dependency and build-policy changes independently of their own results.
Automated layout/focus checks are not human-usability research, a screen-reader
audit or proof of deployed behavior.

Keep generated output, dependencies, TypeScript build metadata, local settings
and test evidence outside commits. Inspect `git diff --check` and the complete
diff. Keep the application versions in `package.json` and both root lockfile
fields synchronized; use `npm version <version> --no-git-tag-version
--ignore-scripts` only for an intended version change, not every build.
Release maintainers review version intent and approval separately from builds.

No build or test command authorizes deployment, repository publication,
license selection or asset redistribution. Preserve component notices and
check [third-party provenance](third-party-notices.md). Root licensing and
other release clearances are not implied by those component notices.


## Contributor Acknowledgment

Thank you to our contributors
- Jeffrey Raj
- Rajesh Bhagat
- Wael AbuSeada
- Krishnan Shankar
- Aman Khabanda
- Abhinav Chawla
- Scott Gorlick
- Rosomak
- Christopher Jeffords
- Aniket Malatpure
- Vijay Vijay-Chegu
- Hrishav Sapkota
