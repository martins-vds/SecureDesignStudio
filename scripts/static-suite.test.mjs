import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const runner = fileURLToPath(new URL("./static-suite.mjs", import.meta.url));

function fixture(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sds-static-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, "scripts"));
  mkdirSync(path.join(dir, "bin"));
  copyFileSync(runner, path.join(dir, "scripts", "static-suite.mjs"));
  writeFileSync(path.join(dir, "scripts", "check-public-package-sources.mjs"), 'console.log("source-check-ran");\n');
  const git = (...args) => {
    const result = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  };
  git("init", "--quiet");
  return {
    dir,
    git,
    executable(name, script) {
      const file = path.join(dir, "bin", name);
      writeFileSync(file, `#!${process.execPath}\n${script}\n`);
      chmodSync(file, 0o755);
    },
    run(args, extraEnv = {}) {
      return spawnSync(process.execPath, [path.join(dir, "scripts", "static-suite.mjs"), ...args], {
        cwd: dir,
        encoding: "utf8",
        env: { ...process.env, ...extraEnv, PATH: `${path.join(dir, "bin")}${path.delimiter}${process.env.PATH}` },
      });
    },
  };
}

test("selection runs only requested checks and rejects invalid names", t => {
  const f = fixture(t);
  const selected = f.run(["--tool", "sources"]);
  assert.equal(selected.status, 0, selected.stderr);
  assert.match(selected.stdout, /PASS sources/);
  assert.doesNotMatch(selected.stdout, /== lint ==/);
  const invalid = f.run(["--tool", "unknown"]);
  assert.notEqual(invalid.status, 0);
  assert.match(invalid.stderr, /Unknown or missing check/);
  assert.notEqual(f.run(["--tool", "sources", "--history"]).status, 0);
});

test("CodeQL results fail the suite even when the analyzer exits successfully, and later checks still run", { skip: process.platform === "win32" }, t => {
  const f = fixture(t);
  f.executable("codeql", `
    const fs = require("node:fs");
    const args = process.argv.slice(2);
    if (args[0] !== "database") process.exit(2);
    if (args[1] === "analyze") {
      if (!args.includes("codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls")) process.exit(2);
      const output = args.find(arg => arg.startsWith("--output="))?.slice(9);
      if (!output) process.exit(2);
      fs.writeFileSync(output, JSON.stringify({ runs: [{ results: process.env.FINDING ? [{}] : [] }] }));
    } else if (args[1] !== "create") process.exit(2);
  `);
  for (const [finding, expected] of [["", 0], ["1", 1]]) {
    const result = f.run(["--tool", "codeql", "--tool", "sources"], { FINDING: finding });
    assert.equal(result.status, expected, result.stderr);
    assert.match(result.stdout, /source-check-ran/);
    assert.match(result.stdout, finding ? /FINDINGS codeql/ : /PASS codeql/);
    const saved = result.stdout.match(/CodeQL SARIF: (.+)/)?.[1];
    assert.ok(saved);
    rmSync(path.dirname(saved), { recursive: true, force: true });
  }
});

test("secrets scanning uses tracked working-tree files and adds history only on request", { skip: process.platform === "win32" }, t => {
  const f = fixture(t);
  writeFileSync(path.join(f.dir, "tracked.txt"), "tracked\n");
  writeFileSync(path.join(f.dir, "untracked.txt"), "untracked\n");
  f.git("add", "tracked.txt");
  f.executable("gitleaks", `
    const fs = require("node:fs");
    const path = require("node:path");
    const args = process.argv.slice(2);
    if (!args.includes("--redact=100") || !args.includes("--exit-code=1")) process.exit(2);
    if (args[0] === "dir") {
      const dir = args.at(-1);
      if (!fs.existsSync(path.join(dir, "tracked.txt")) || fs.existsSync(path.join(dir, "untracked.txt"))) process.exit(2);
      console.log("[]");
    } else if (args[0] === "git" && args.includes("--log-opts=--all")) console.log("[]");
    else process.exit(2);
  `);
  const basic = f.run(["--tool", "secrets"]);
  assert.equal(basic.status, 0, basic.stderr);
  assert.match(basic.stdout, /dir scan completed/);
  assert.doesNotMatch(basic.stdout, /git scan completed/);
  const history = f.run(["--tool", "secrets", "--history"]);
  assert.equal(history.status, 0, history.stderr);
  assert.match(history.stdout, /dir scan completed/);
  assert.match(history.stdout, /git scan completed/);
});

test("secret findings fail without printing the secret and do not prevent history scanning", { skip: process.platform === "win32" }, t => {
  const f = fixture(t);
  writeFileSync(path.join(f.dir, "tracked.txt"), "placeholder\n");
  f.git("add", "tracked.txt");
  f.executable("gitleaks", `
    const path = require("node:path");
    const args = process.argv.slice(2);
    if (args[0] === "dir") {
      console.log(JSON.stringify([{ File: path.join(args.at(-1), "tracked.txt"), RuleID: "test-rule",
        StartLine: 3, Secret: "DO-NOT-PRINT-THIS", Match: "DO-NOT-PRINT-THIS" }]));
      process.exit(1);
    }
    if (args[0] === "git") console.log("[]");
    else process.exit(2);
  `);
  const result = f.run(["--tool", "secrets", "--history"]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /test-rule: tracked\.txt:3/);
  assert.match(result.stdout, /git scan completed/);
  assert.match(result.stdout, /FINDINGS secrets/);
  assert.doesNotMatch(result.stdout + result.stderr, /DO-NOT-PRINT-THIS/);
});

test("npm audits both dependency trees and fails on a high advisory", { skip: process.platform === "win32" }, t => {
  const f = fixture(t);
  mkdirSync(path.join(f.dir, "api"));
  const log = path.join(f.dir, "audit-log");
  f.executable("npm", `
    const fs = require("node:fs");
    const path = require("node:path");
    const api = process.cwd().endsWith(path.sep + "api");
    fs.appendFileSync(process.env.AUDIT_LOG, api ? "api\\n" : "frontend\\n");
    if (api !== process.argv.includes("--omit=dev")) process.exit(2);
    const findings = process.env.HIGH && !api
      ? { example: { severity: "high", via: [{ url: "https://example.test/advisory" }] } } : {};
    console.log(JSON.stringify({ vulnerabilities: findings }));
    process.exit(Object.keys(findings).length ? 1 : 0);
  `);
  const result = f.run(["--tool", "audit"], { HIGH: "1", AUDIT_LOG: log });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /FINDINGS audit/);
  assert.equal(readFileSync(log, "utf8"), "frontend\napi\n");
});

test("bootstrap is opt-in and still runs selected checks after an install failure", { skip: process.platform === "win32" }, t => {
  const f = fixture(t);
  mkdirSync(path.join(f.dir, "api"));
  const log = path.join(f.dir, "install-log");
  f.executable("npm", `
    const fs = require("node:fs");
    const path = require("node:path");
    const api = process.cwd().endsWith(path.sep + "api");
    if (process.argv.slice(2).join(" ") !== "ci --ignore-scripts --no-audit --no-fund") process.exit(2);
    fs.appendFileSync(process.env.INSTALL_LOG, api ? "api\\n" : "frontend\\n");
    process.exit(api ? 1 : 0);
  `);
  const normal = f.run(["--tool", "sources"], { INSTALL_LOG: log });
  assert.equal(normal.status, 0, normal.stderr);
  const result = f.run(["--bootstrap", "--tool", "sources"], { INSTALL_LOG: log });
  assert.equal(result.status, 1);
  assert.match(result.stdout, /PASS sources/);
  assert.equal(readFileSync(log, "utf8"), "frontend\napi\n");
});

test("real Gitleaks distinguishes untracked files, working-tree findings and history", {
  skip: !process.env.SDS_TEST_GITLEAKS,
}, t => {
  const f = fixture(t);
  const token = ["gh", "p_", randomBytes(18).toString("hex")].join("");
  writeFileSync(path.join(f.dir, "tracked.txt"), "benign\n");
  writeFileSync(path.join(f.dir, "untracked.txt"), token);
  f.git("add", "tracked.txt");
  let result = f.run(["--tool", "secrets"]);
  assert.equal(result.status, 0, result.stderr);
  writeFileSync(path.join(f.dir, "tracked.txt"), token);
  result = f.run(["--tool", "secrets"]);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /tracked\.txt:1/);
  assert.doesNotMatch(result.stdout + result.stderr, new RegExp(token));
  f.git("add", "tracked.txt");
  f.git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qm", "fixture");
  writeFileSync(path.join(f.dir, "tracked.txt"), "benign\n");
  result = f.run(["--tool", "secrets"]);
  assert.equal(result.status, 0, result.stderr);
  result = f.run(["--tool", "secrets", "--history"]);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /FINDINGS secrets/);
  assert.doesNotMatch(result.stdout + result.stderr, new RegExp(token));
});
