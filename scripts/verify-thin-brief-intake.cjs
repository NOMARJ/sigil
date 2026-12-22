#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const ARCHIVE_DIR = path.join(process.cwd(), '.nomark/briefs/archive/cross-repo');

function validateBrief(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const brief = JSON.parse(raw);
  return {
    file: path.basename(filePath),
    source_is_linear: Boolean(brief.source && brief.source.repo === 'linear'),
    ac_is_empty_array: Array.isArray(brief.acceptance_criteria) && brief.acceptance_criteria.length === 0,
    has_claimed_by: Boolean(brief.claimed_by),
    has_claimed_at: Boolean(brief.claimed_at),
    status_not_pending: brief.status !== 'pending'
  };
}

const files = fs.readdirSync(ARCHIVE_DIR)
  .filter(f => /^linear-NOM-.*\.json$/.test(f))
  .map(f => path.join(ARCHIVE_DIR, f));

if (files.length === 0) {
  console.error('No archived linear briefs found at: ' + ARCHIVE_DIR);
  process.exit(1);
}

const results = files.map(validateBrief);

function isPassed(r) {
  return r.source_is_linear && r.ac_is_empty_array && r.has_claimed_by && r.has_claimed_at && r.status_not_pending;
}

const passed = results.filter(isPassed);
const failed = results.filter(r => !isPassed(r));

const report = {
  archive_dir: ARCHIVE_DIR,
  total: results.length,
  passed: passed.length,
  failed: failed.length,
  sample_briefs: results.slice(0, 3),
  failed_details: failed,
  validation_result: failed.length === 0 ? 'PASS' : 'FAIL'
};

console.log(JSON.stringify(report, null, 2));
process.exit(failed.length === 0 ? 0 : 1);
