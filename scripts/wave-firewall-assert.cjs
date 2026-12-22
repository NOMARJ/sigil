#!/usr/bin/env node
/**
 * Wave Context Firewall — guard + allowlist (F-058 / US-001).
 *
 * The load-bearing invariant of the /wave orchestrator: the parent process
 * may consume ONLY bounded, structured child artifacts — never a child's raw
 * transcript (stdout.log) or full working state (progress.md). This module
 * makes that invariant falsifiable at runtime.
 *
 * Allowlist for any path under {runDir}/units/{unit}/:
 *   - status.jsonl        (heartbeat records)
 *   - report.json         (terminal result)
 *   - trust.json          (bounded session-end trust verdict — F-059)
 *   - evidence/<name>.md   (evidence files)
 * Anything else under units/ (stdout.log, progress.md, …) is a FIREWALL BREACH.
 *
 * installFirewallGuard() monkeypatches fs.readFileSync so any read of a
 * non-allowlisted child artifact THROWS. Allowlisted child reads are appended
 * to a reads log. validateReadsLog() re-checks a reads log after the fact.
 *
 * Usage (CLI):
 *   node wave-firewall-assert.cjs validate <reads.jsonl>
 *   node wave-firewall-assert.cjs check <runDir>
 */
"use strict";

const fs = require("fs");
const path = require("path");

const ALLOWED_BASENAMES = new Set(["status.jsonl", "report.json", "trust.json"]);

/** Is a path (relative to a unit dir) an allowlisted child artifact? */
function isAllowlistedUnitPath(relUnitPath) {
  const norm = relUnitPath.split(path.sep).join("/");
  if (ALLOWED_BASENAMES.has(norm)) return true;
  // evidence/<something>.md
  if (/^evidence\/[^/]+\.md$/.test(norm)) return true;
  return false;
}

/**
 * Given an absolute path and the run dir, returns the unit-relative path if the
 * path lives under {runDir}/units/{unit}/, else null (not child-derived data).
 */
function unitRelativePath(absPath, runDir) {
  const unitsRoot = path.resolve(runDir, "units");
  const resolved = path.resolve(absPath);
  if (resolved === unitsRoot || !resolved.startsWith(unitsRoot + path.sep)) {
    return null;
  }
  // strip "units/<unit>/" → leave the rest
  const afterUnits = resolved.slice(unitsRoot.length + 1); // "<unit>/<rest...>"
  const firstSep = afterUnits.indexOf(path.sep);
  if (firstSep === -1) return null; // directly the unit dir, no file
  return afterUnits.slice(firstSep + 1);
}

/**
 * Install the firewall guard. Returns an uninstall() fn and the reads log path.
 * Every child-derived read is classified:
 *   - allowlisted  → appended to readsLogPath, read proceeds
 *   - not allowed  → throws FIREWALL BREACH (the falsifiable failure)
 * Reads outside {runDir}/units/ are untouched.
 */
function installFirewallGuard({ runDir, readsLogPath }) {
  const originalReadFileSync = fs.readFileSync;
  fs.mkdirSync(path.dirname(readsLogPath), { recursive: true });

  fs.readFileSync = function patchedReadFileSync(file, options) {
    try {
      const asPath = typeof file === "string" || Buffer.isBuffer(file) ? String(file) : null;
      if (asPath) {
        const rel = unitRelativePath(asPath, runDir);
        if (rel !== null) {
          if (!isAllowlistedUnitPath(rel)) {
            throw new Error(
              `FIREWALL BREACH: parent read non-allowlisted child artifact "${rel}" (${asPath})`
            );
          }
          fs.appendFileSync(
            readsLogPath,
            JSON.stringify({ ts: new Date().toISOString(), rel, abs: path.resolve(asPath) }) + "\n"
          );
        }
      }
    } catch (e) {
      if (e && /FIREWALL BREACH/.test(e.message)) throw e;
      // logging hiccups must not mask the real read
    }
    return originalReadFileSync.call(fs, file, options);
  };

  return {
    readsLogPath,
    uninstall() {
      fs.readFileSync = originalReadFileSync;
    },
  };
}

/**
 * Classify an absolute path against the firewall allowlist (US-009).
 * Returns { childDerived, allowed, rel }:
 *   - childDerived false → not under {runDir}/units/ → caller may read freely
 *   - childDerived true, allowed true  → allowlisted child artifact
 *   - childDerived true, allowed false → a FIREWALL BREACH if read
 */
function classifyChildPath(absPath, runDir) {
  const rel = unitRelativePath(String(absPath), runDir);
  if (rel === null) return { childDerived: false, allowed: true, rel: null };
  return { childDerived: true, allowed: isAllowlistedUnitPath(rel), rel };
}

// Subprocess binaries whose purpose is to RETURN file content to the parent.
// Spawning these against a non-allowlisted child artifact is a parent read.
// (Spawning `claude`/`git`/`node` with a unit path is parent→child handoff, not
// a read, and must not be flagged.)
const READER_BINARIES = new Set(["cat", "head", "tail", "less", "more", "od", "xxd", "strings", "nl", "tac", "bat"]);

/**
 * Extended firewall guard (US-009). Covers every entry point a parent could use
 * to consume child output — string- and fd-argument fs.readFileSync,
 * fs.promises.readFile, fs.createReadStream, and reader subprocesses (cat/...).
 * Any non-allowlisted child read THROWS `FIREWALL BREACH`; allowlisted reads are
 * appended to the reads log. Returns { readsLogPath, uninstall() }.
 */
function installFullFirewallGuard({ runDir, readsLogPath }) {
  const cp = require("child_process");
  fs.mkdirSync(path.dirname(readsLogPath), { recursive: true });

  const orig = {
    readFileSync: fs.readFileSync,
    openSync: fs.openSync,
    closeSync: fs.closeSync,
    promisesReadFile: fs.promises.readFile,
    createReadStream: fs.createReadStream,
    execSync: cp.execSync,
    execFileSync: cp.execFileSync,
    exec: cp.exec,
    execFile: cp.execFile,
    spawn: cp.spawn,
    spawnSync: cp.spawnSync,
  };
  const fdToPath = new Map(); // fd → absPath, for paths under units/

  function logAllowed(rel, absPath) {
    try {
      fs.appendFileSync(
        readsLogPath,
        JSON.stringify({ ts: new Date().toISOString(), rel, abs: path.resolve(absPath) }) + "\n"
      );
    } catch {
      /* logging hiccups must not mask the real read */
    }
  }

  // Throws on a non-allowlisted child path; logs an allowlisted one. No-op otherwise.
  function gate(absPath) {
    const { childDerived, allowed, rel } = classifyChildPath(absPath, runDir);
    if (!childDerived) return;
    if (!allowed) {
      throw new Error(`FIREWALL BREACH: parent read non-allowlisted child artifact "${rel}" (${absPath})`);
    }
    logAllowed(rel, absPath);
  }

  // 1. fs.readFileSync — string/Buffer path AND fd argument
  fs.readFileSync = function patchedReadFileSync(file, options) {
    if (typeof file === "number") {
      const p = fdToPath.get(file);
      if (p) gate(p);
    } else if (typeof file === "string" || Buffer.isBuffer(file)) {
      gate(path.resolve(String(file)));
    }
    return orig.readFileSync.call(fs, file, options);
  };

  // 2. fs.openSync — record fd → path so fd-argument reads can be classified
  fs.openSync = function patchedOpenSync(p, ...rest) {
    const fd = orig.openSync.call(fs, p, ...rest);
    try {
      if (typeof p === "string" || Buffer.isBuffer(p)) {
        const abs = path.resolve(String(p));
        if (classifyChildPath(abs, runDir).childDerived) fdToPath.set(fd, abs);
      }
    } catch {
      /* tracking is best-effort */
    }
    return fd;
  };
  fs.closeSync = function patchedCloseSync(fd) {
    fdToPath.delete(fd);
    return orig.closeSync.call(fs, fd);
  };

  // 3. fs.promises.readFile — path argument
  fs.promises.readFile = function patchedPromisesReadFile(p, options) {
    if (typeof p === "string" || Buffer.isBuffer(p)) {
      try {
        gate(path.resolve(String(p)));
      } catch (e) {
        return Promise.reject(e);
      }
    }
    return orig.promisesReadFile.call(fs.promises, p, options);
  };

  // 4. fs.createReadStream — classify synchronously at call time
  fs.createReadStream = function patchedCreateReadStream(p, options) {
    if (typeof p === "string" || Buffer.isBuffer(p)) gate(path.resolve(String(p)));
    return orig.createReadStream.call(fs, p, options);
  };

  // 5. reader subprocesses — flag `cat <non-allowlisted-child-artifact>` etc.
  function scanSubprocess(bin, tokens) {
    const shellTokens = String(bin || "").split(/\s+/);
    const firstBin = path.basename(shellTokens[0] || "");
    const allTokens = [...shellTokens.slice(1), ...tokens.filter((x) => typeof x === "string")];
    if (!READER_BINARIES.has(firstBin)) return;
    for (const tok of allTokens) {
      for (const piece of String(tok).split(/\s+/)) {
        if (!piece.includes("/")) continue;
        const { childDerived, allowed, rel } = classifyChildPath(path.resolve(piece), runDir);
        if (childDerived && !allowed) {
          throw new Error(`FIREWALL BREACH: reader subprocess consumes non-allowlisted child artifact "${rel}" (${piece})`);
        }
      }
    }
  }

  cp.execSync = function patchedExecSync(command, options) {
    scanSubprocess(command, []);
    return orig.execSync.call(cp, command, options);
  };
  cp.execFileSync = function patchedExecFileSync(file, args, options) {
    scanSubprocess(file, Array.isArray(args) ? args : []);
    return orig.execFileSync.call(cp, file, args, options);
  };
  cp.exec = function patchedExec(command, ...rest) {
    scanSubprocess(command, []);
    return orig.exec.call(cp, command, ...rest);
  };
  cp.execFile = function patchedExecFile(file, args, ...rest) {
    scanSubprocess(file, Array.isArray(args) ? args : []);
    return orig.execFile.call(cp, file, args, ...rest);
  };
  cp.spawn = function patchedSpawn(command, args, options) {
    scanSubprocess(command, Array.isArray(args) ? args : []);
    return orig.spawn.call(cp, command, args, options);
  };
  cp.spawnSync = function patchedSpawnSync(command, args, options) {
    scanSubprocess(command, Array.isArray(args) ? args : []);
    return orig.spawnSync.call(cp, command, args, options);
  };

  return {
    readsLogPath,
    uninstall() {
      fs.readFileSync = orig.readFileSync;
      fs.openSync = orig.openSync;
      fs.closeSync = orig.closeSync;
      fs.promises.readFile = orig.promisesReadFile;
      fs.createReadStream = orig.createReadStream;
      cp.execSync = orig.execSync;
      cp.execFileSync = orig.execFileSync;
      cp.exec = orig.exec;
      cp.execFile = orig.execFile;
      cp.spawn = orig.spawn;
      cp.spawnSync = orig.spawnSync;
    },
  };
}

/** Validate a reads log: every recorded child-derived read must be allowlisted. */
function validateReadsLog(readsLogPath) {
  const violations = [];
  let count = 0;
  if (!fs.existsSync(readsLogPath)) {
    return { ok: true, count: 0, violations, note: "no child reads recorded" };
  }
  const lines = fs.readFileSync(readsLogPath, "utf8").split("\n").filter(Boolean);
  for (const line of lines) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      continue; // forward-compat: skip unrecognised records
    }
    if (typeof rec.rel !== "string") continue;
    count += 1;
    if (!isAllowlistedUnitPath(rec.rel)) violations.push(rec.rel);
  }
  return { ok: violations.length === 0, count, violations };
}

/**
 * Check a finished run dir: stdout.log files must EXIST (children wrote them)
 * yet must NOT appear in the reads log (parent never read them).
 */
function checkRun(runDir) {
  const readsLogPath = path.join(runDir, "reads.jsonl");
  const readsResult = validateReadsLog(readsLogPath);
  const unitsRoot = path.join(runDir, "units");
  const stdoutLogs = [];
  if (fs.existsSync(unitsRoot)) {
    for (const unit of fs.readdirSync(unitsRoot)) {
      const log = path.join(unitsRoot, unit, "stdout.log");
      if (fs.existsSync(log)) stdoutLogs.push(`${unit}/stdout.log`);
    }
  }
  let readsRaw = "";
  if (fs.existsSync(readsLogPath)) readsRaw = fs.readFileSync(readsLogPath, "utf8");
  const leakedTranscripts = stdoutLogs.filter((rel) => readsRaw.includes(rel));
  return {
    ok: readsResult.ok && leakedTranscripts.length === 0,
    childReads: readsResult.count,
    allowlistViolations: readsResult.violations,
    stdoutLogsPresent: stdoutLogs,
    leakedTranscripts,
  };
}

module.exports = {
  ALLOWED_BASENAMES,
  isAllowlistedUnitPath,
  unitRelativePath,
  installFirewallGuard,
  installFullFirewallGuard,
  classifyChildPath,
  READER_BINARIES,
  validateReadsLog,
  checkRun,
};

if (require.main === module) {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === "validate" && arg) {
    const r = validateReadsLog(arg);
    console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  } else if (cmd === "check" && arg) {
    const r = checkRun(arg);
    console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  } else {
    console.error("usage: wave-firewall-assert.cjs <validate <reads.jsonl> | check <runDir>>");
    process.exit(2);
  }
}
