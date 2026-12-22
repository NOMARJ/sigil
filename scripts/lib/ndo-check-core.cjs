"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

function runFinding(severity, code, req, ref, message) {
  return {
    severity,
    code,
    requirement_id: req.id,
    ndo_source: req.ndo_source,
    ref,
    message,
  };
}

function listSkillFiles(skillsDir) {
  let entries;
  try {
    entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const out = [];
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const f = path.join(skillsDir, e.name, "SKILL.md");
    if (fs.existsSync(f)) out.push(f);
  }
  return out;
}

function isGitRepo(root) {
  const res = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], { cwd: root, encoding: "utf8" });
  return res.status === 0 && String(res.stdout).trim() === "true";
}

module.exports = {
  runFinding,
  listSkillFiles,
  isGitRepo,
};
