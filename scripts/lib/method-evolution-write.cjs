// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: give legacy policy writers the same exact-byte amendment boundary.
 * Failure mode: no Git parent, changed bytes, missing signer or missing amendment refuses before writing.
 * Validation: node --test scripts/__tests__/method-evolution-writes.test.cjs
 */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const S = require("./method-evolution-store.cjs");
function guardedWrite(file, contents, options, env = process.env) {
  if(options!==undefined && options!=="utf8" && options!=="utf-8") throw new Error("policy writes require exact UTF-8 replacement semantics");
  if(Buffer.isBuffer(contents)) contents=new (require("node:util").TextDecoder)("utf-8",{fatal:true}).decode(contents);
  if(typeof contents!=="string") throw new Error("policy contents must be UTF-8 text");
  const absolute = path.resolve(file);
  let parent = path.dirname(absolute);
  while (!fs.existsSync(parent)) parent = path.dirname(parent);
  const root = S.rootAt(parent);
  const rel = path.relative(root, absolute).split(path.sep).join("/");
  S.safePath(root, rel, true);
  const before = fs.existsSync(absolute) ? S.readText(absolute) : "";
  const after = contents;
  if (before === after && fs.existsSync(absolute)) return;
  S.requireAmendment(root, rel, before, after, env);
  const fresh = fs.existsSync(absolute) ? S.readText(absolute) : "";
  if (fresh !== before) throw new Error("policy changed during authorisation");
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, Buffer.from(after,"utf8"));
}
module.exports = { guardedWrite };
