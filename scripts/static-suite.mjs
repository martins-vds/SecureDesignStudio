import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const names = ["lint", "typecheck", "codeql", "shellcheck", "powershell", "actionlint", "secrets", "audit", "sources"];
const withdrawnAdvisory = "https://github.com/advisories/ghsa-fc5q-39xc-vjpf";

class CheckError extends Error {
  constructor(message, status = "ERROR") {
    super(message);
    this.status = status;
  }
}

function usage() {
  console.log(`Usage: static-suite [--tool NAME ...] [--history] [--bootstrap] [--help]
Checks: ${names.join(", ")}
Without --tool, all checks run. --history adds locally available Git history
to the secrets scan. --bootstrap installs the root and API npm dependencies
using npm ci --ignore-scripts; other tools must be installed separately.`);
}

function options(args) {
  const selected = new Set();
  let history = false;
  let bootstrap = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--help") return { help: true };
    if (args[i] === "--history") history = true;
    else if (args[i] === "--bootstrap") bootstrap = true;
    else if (args[i] === "--tool") {
      const name = args[++i];
      if (!names.includes(name)) throw new Error(`Unknown or missing check: ${name ?? ""}`);
      selected.add(name);
    } else throw new Error(`Unknown argument: ${args[i]}`);
  }
  if (!selected.size) names.forEach(name => selected.add(name));
  if (history && !selected.has("secrets")) throw new Error("--history requires the secrets check.");
  return { selected, history, bootstrap };
}

function command(program, args, { cwd = root, capture = false } = {}) {
  const result = spawnSync(program, args, {
    cwd,
    encoding: "utf8",
    stdio: capture ? ["ignore", "pipe", "pipe"] : "inherit",
    // npm is a fixed command with fixed arguments; Windows distributes it as npm.cmd.
    shell: process.platform === "win32" && program === "npm",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw new CheckError(`Could not run ${program}: ${result.error.message}`,
    result.error.code === "ENOENT" ? "MISSING" : "ERROR");
  if (result.signal) throw new CheckError(`${program} terminated by ${result.signal}.`);
  return result;
}

function checked(program, args, opts = {}) {
  const result = command(program, args, opts);
  if (result.status !== 0) {
    throw new CheckError(`${program} failed with exit code ${result.status}.`,
      opts.findingsExit === result.status ? "FINDINGS" :
        opts.missingExit === result.status ? "MISSING" : "ERROR");
  }
  return result;
}

function trackedFiles() {
  const result = checked("git", ["ls-files", "-z", "--cached"], { capture: true });
  return [...new Set(result.stdout.split("\0").filter(Boolean))].filter(file => {
    try { lstatSync(path.join(root, file)); return true; }
    catch (error) {
      if (error.code === "ENOENT") return false;
      throw error;
    }
  });
}

function sourceFiles() {
  const result = checked("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { capture: true });
  return [...new Set(result.stdout.split("\0").filter(Boolean))].filter(file => existsSync(path.join(root, file)));
}

function tempDirectory(prefix, callback) {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  try { return callback(dir); }
  finally { rmSync(dir, { recursive: true, force: true }); }
}

function snapshotTracked(dir) {
  for (const file of trackedFiles()) {
    const source = path.resolve(root, file);
    const destination = path.resolve(dir, file);
    if (!source.startsWith(`${root}${path.sep}`) || !destination.startsWith(`${dir}${path.sep}`)) {
      throw new Error(`Cannot safely scan tracked path: ${file}`);
    }
    let component = root;
    for (const part of file.split("/")) {
      component = path.join(component, part);
      if (lstatSync(component).isSymbolicLink()) throw new Error(`Cannot scan a symlinked tracked path: ${file}`);
    }
    if (!lstatSync(source).isFile()) throw new Error(`Tracked path is not a regular file: ${file}`);
    mkdirSync(path.dirname(destination), { recursive: true });
    copyFileSync(source, destination);
  }
}

function parseAudit(result, api) {
  let report;
  try { report = JSON.parse(result.stdout); }
  catch { throw new Error("npm audit did not return valid JSON."); }
  if (report.error) throw new Error(`npm audit failed (${report.error.code ?? "unknown error"}).`);
  if (!report.vulnerabilities || typeof report.vulnerabilities !== "object") {
    throw new Error("npm audit failed or returned an incomplete report.");
  }
  const vulnerabilities = report.vulnerabilities;
  const high = Object.entries(vulnerabilities).filter(([, v]) => ["high", "critical"].includes(v.severity));
  function advisories(name, visited = new Set()) {
    if (visited.has(name) || !vulnerabilities[name]) return [];
    visited.add(name);
    const via = vulnerabilities[name].via;
    if (!Array.isArray(via)) throw new Error("npm audit returned malformed advisory data.");
    return via.flatMap(item => typeof item === "string" ? advisories(item, new Set(visited)) : [item]);
  }
  const onlyWithdrawn = !api && high.length > 0 && high.every(([name]) => {
    const found = advisories(name);
    return found.length > 0 && found.every(item => item?.url?.toLowerCase() === withdrawnAdvisory);
  });
  if ((result.status !== 0 || high.length > 0) && !onlyWithdrawn) {
    throw new CheckError(`npm audit ${api ? "API" : "frontend"} failed or found high/critical advisories.`,
      high.length ? "FINDINGS" : "ERROR");
  }
  if (onlyWithdrawn) console.warn(`Ignoring withdrawn advisory ${withdrawnAdvisory}, matching CI.`);
}

function sarifFindings(file) {
  let report;
  try { report = JSON.parse(readFileSync(file, "utf8")); }
  catch { throw new Error("CodeQL did not produce valid SARIF."); }
  if (!Array.isArray(report.runs) || !report.runs.length ||
      report.runs.some(run => !Array.isArray(run.results))) {
    throw new Error("CodeQL produced incomplete SARIF results.");
  }
  return report.runs.reduce((count, run) => count + run.results.length, 0);
}

function scanSecrets(mode, target, extra = []) {
  const result = command("gitleaks", [mode, "--redact=100", "--exit-code=1", "--no-banner",
    "--report-format=json", "--report-path=-", ...extra, target], { capture: true });
  if (result.status !== 0 && result.status !== 1) {
    throw new CheckError(`gitleaks failed with exit code ${result.status}: ${result.stderr.trim()}`);
  }
  let findings;
  try { findings = JSON.parse(result.stdout); }
  catch { throw new CheckError("Gitleaks did not return valid JSON."); }
  if (!Array.isArray(findings)) throw new CheckError("Gitleaks returned an incomplete report.");
  for (const finding of findings) {
    if (typeof finding.File !== "string" || typeof finding.RuleID !== "string" ||
        !Number.isInteger(finding.StartLine)) throw new CheckError("Gitleaks returned a malformed finding.");
    const file = mode === "dir" ? path.relative(target, finding.File) : finding.File;
    console.log(`${finding.RuleID}: ${file}:${finding.StartLine}`);
  }
  if (result.status === 1 || findings.length) throw new CheckError("Gitleaks reported potential secrets.", "FINDINGS");
  console.log(`${mode} scan completed without findings.`);
}

function runSuite({ selected, history }) {
  const results = [];
  function run(name, action) {
    if (!selected.has(name)) return;
    console.log(`\n== ${name} ==`);
    try {
      action();
      results.push({ name, status: "PASS" });
    } catch (error) {
      console.error(`${name}: ${error.message}`);
      results.push({ name, status: error.status ?? "ERROR" });
    }
  }
  const node = process.execPath;

  run("lint", () => {
    const eslint = path.join(root, "node_modules", "eslint", "bin", "eslint.js");
    if (!existsSync(eslint)) throw new CheckError("ESLint is not installed; use --bootstrap or npm ci.", "MISSING");
    const files = sourceFiles().filter(file => /\.(?:[cm]?js|jsx|tsx?)$/i.test(file));
    if (!files.length) throw new CheckError("No JavaScript or TypeScript source files found.");
    checked(node, [eslint, "--max-warnings=0", "--", ...files], { findingsExit: 1 });
  });
  run("typecheck", () => {
    const checks = [root, path.join(root, "api")];
    const failures = [];
    for (const project of checks) {
      const tsc = path.join(project, "node_modules", "typescript", "bin", "tsc");
      try {
        if (!existsSync(tsc)) throw new CheckError(`TypeScript is not installed in ${project}; use --bootstrap or npm ci.`, "MISSING");
        checked(node, [tsc, "--project", project, "--noEmit", "--incremental", "false"]);
      } catch (error) { failures.push(error); console.error(error.message); }
    }
    if (failures.length) {
      const status = failures.every(error => error.status === "MISSING") ? "MISSING" : "ERROR";
      throw new CheckError("One or more TypeScript projects failed.", status);
    }
  });
  run("codeql", () => tempDirectory("sds-codeql-", dir => {
    const ram = process.env.SDS_CODEQL_RAM_MB ?? "4096";
    if (!/^[0-9]+$/.test(ram) || Number(ram) < 2048 || !Number.isSafeInteger(Number(ram))) {
      throw new CheckError("SDS_CODEQL_RAM_MB must be a whole number of at least 2048.");
    }
    const database = path.join(dir, "database");
    const sarif = path.join(dir, "results.sarif");
    checked("codeql", ["database", "create", database, "--language=javascript", `--source-root=${root}`,
      `--codescanning-config=${path.join(root, "scripts", "codeql-config.yml")}`,
      "--threads=1", `--ram=${ram}`, "--overwrite", "--quiet"]);
    checked("codeql", ["database", "analyze", database,
      "codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls",
      "--format=sarif-latest", `--output=${sarif}`, "--threads=1", `--ram=${ram}`, "--quiet"]);
    const count = sarifFindings(sarif);
    const resultsDir = mkdtempSync(path.join(tmpdir(), "sds-codeql-results-"));
    const resultsPath = path.join(resultsDir, "results.sarif");
    copyFileSync(sarif, resultsPath);
    console.log(`CodeQL SARIF: ${resultsPath}`);
    if (count) throw new CheckError(`CodeQL reported ${count} finding(s).`, "FINDINGS");
  }));
  run("shellcheck", () => {
    const files = sourceFiles().filter(file => file.endsWith(".sh"));
    if (files.length) checked("shellcheck", ["--", ...files], { findingsExit: 1 });
  });
  run("powershell", () => {
    const files = sourceFiles().filter(file => /\.(ps1|psm1|psd1)$/i.test(file));
    if (!files.length) return;
    const script = path.join(root, "scripts", "static-powershell.ps1");
    checked("pwsh", ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", script, ...files],
      { findingsExit: 1, missingExit: 3 });
  });
  run("actionlint", () => checked("actionlint", [], { findingsExit: 1 }));
  run("secrets", () => {
    const failures = [];
    try {
      tempDirectory("sds-secrets-", dir => {
        snapshotTracked(dir);
        scanSecrets("dir", dir);
      });
    } catch (error) { failures.push(error); console.error(error.message); }
    if (history) {
      try { scanSecrets("git", root, ["--log-opts=--all"]); }
      catch (error) { failures.push(error); console.error(error.message); }
    }
    if (failures.length) {
      const status = failures.find(error => error.status !== "FINDINGS")?.status ?? "FINDINGS";
      throw new CheckError("Secrets scan failed or found potential secrets.", status);
    }
  });
  run("audit", () => {
    const failures = [];
    for (const [cwd, api] of [[root, false], [path.join(root, "api"), true]]) {
      try {
        const args = ["audit", "--audit-level=high", "--json"];
        if (api) args.push("--omit=dev");
        parseAudit(command("npm", args, { cwd, capture: true }), api);
      } catch (error) { failures.push(error); console.error(error.message); }
    }
    if (failures.length) {
      const status = failures.find(error => error.status !== "FINDINGS")?.status ?? "FINDINGS";
      throw new CheckError("One or more npm audits failed.", status);
    }
  });
  run("sources", () => checked(node, [path.join(root, "scripts", "check-public-package-sources.mjs")]));
  console.log("\n== Summary ==");
  results.forEach(({ name, status }) => console.log(`${status} ${name}`));
  return results.every(result => result.status === "PASS") ? 0 : 1;
}

function main() {
  const opts = options(process.argv.slice(2));
  if (opts.help) { usage(); return 0; }
  if (opts.bootstrap) {
    let failed = false;
    for (const cwd of [root, path.join(root, "api")]) {
      try { checked("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd }); }
      catch (error) { failed = true; console.error(error.message); }
    }
    if (failed) console.error("Bootstrap failed; continuing with the selected checks.");
    const status = runSuite(opts);
    return failed ? 1 : status;
  }
  return runSuite(opts);
}

try { process.exitCode = main(); }
catch (error) { console.error(error.message); process.exitCode = 1; }
