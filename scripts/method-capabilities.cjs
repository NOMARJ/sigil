#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

// Intent: inspect installed artifacts without loading hooks or calling a provider.
// Failure: absent, changed or unreadable evidence is unknown; configuration is not activation.
// Evidence: source fingerprints are reviewed implementation evidence, not runtime attestation.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

// Exact Git blob d14494c7b5b16316880fb46ce616dc5b0a52f3cd, decoded as base64.
const REVIEWED_JUDGE = '77c86cd767a2c494b71a4a88d01d557bd085bf02000a03ba029c55081f7ba088';
const REVIEWED_UNWIRED_AUDITORS = new Set([
  '6863cf96abca9ffed0e9617e8424cb56defc0d33260fa6d17a7c95fe4f38db70',
  'f11e8a6d7387bd54edd4154ab21cdc59b2d7190cea0df2d8ad63978efec0b9dc',
  '0397ee971b5fd8904e57258566e5900c1175a1d34531db5b3b144386aa0dcc35',
]);

function inspectFile(root, rel) {
  try {
    const bytes = fs.readFileSync(path.join(root, rel));
    return { path: rel, status: 'present', sha256: createHash('sha256').update(bytes).digest('hex') };
  } catch (error) {
    return { path: rel, status: error.code === 'ENOENT' ? 'absent' : 'unreadable', sha256: null };
  }
}

function implementationRoot(root) {
  // An installed project's own scripts take precedence over nested vendor trees.
  // The monorepo's scripts symlink is also an intentional entry to that surface.
  if (fs.existsSync(path.join(root, 'scripts'))) return root;
  for (const rel of ['packages/method/nomark_v2/code', 'nomark_v2/code']) {
    if (fs.existsSync(path.join(root, rel, 'scripts'))) return path.join(root, rel);
  }
  return root;
}

function configuration(root) {
  try {
    const config = JSON.parse(fs.readFileSync(path.join(root, '.nomark', 'config.json'), 'utf8'));
    const judge = config.faithfulness_judge;
    if (judge?.enabled === false) return 'disabled';
    return judge?.mode === 'shadow' || judge?.mode === 'production' ? judge.mode : 'unknown';
  } catch { return 'unknown'; }
}

function inspectCapabilities(root) {
  const project = path.resolve(root);
  const source = implementationRoot(project);
  // Optional inspection data, not an executable dependency of this diagnostic.
  const judge = inspectFile(source, path.posix.join('scripts', 'faithfulness-judge.cjs'));
  const candidates = ['claude-harness/hooks/session-end-auditor.cjs', '.claude/hooks/session-end-auditor.cjs'];
  const auditor = candidates.map((rel) => inspectFile(source, rel)).find((entry) => entry.status === 'present') ?? inspectFile(source, candidates[0]);
  const reviewedUnwired = REVIEWED_UNWIRED_AUDITORS.has(auditor.sha256);
  return {
    schema: 'nomark/method-capabilities/0.1',
    inspection: 'read_only_source_artifacts',
    source_root: source,
    faithfulness: {
      standalone: { ...judge, implementation: judge.sha256 === REVIEWED_JUDGE ? 'reviewed_standalone' : judge.status === 'absent' ? 'absent' : 'unknown', provider_acceptance: 'unknown' },
      session_end: { ...auditor, source_wiring: reviewedUnwired ? 'not_wired' : 'unknown', host_registration: 'unknown', effective_runtime: 'unknown' },
      scoring: { configured_mode: configuration(project), source_effect: reviewedUnwired ? 'inactive' : 'unknown', calibration: 'unknown', security_effectiveness: 'unknown' },
    },
    limits: [
      'Artifact presence and source review do not establish host registration, provider access or live execution.',
      'Configured shadow or production mode does not establish wired scoring or calibration.',
      'This inventory is diagnostic; it does not grant authority or replace a protected runtime check.',
    ],
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length > 0 && (args.length !== 2 || args[0] !== '--root')) {
    process.stderr.write('Usage: node scripts/method-capabilities.cjs [--root PATH]\n');
    process.exitCode = 2;
  } else {
    process.stdout.write(JSON.stringify(inspectCapabilities(args[1] ?? process.cwd()), null, 2) + '\n');
  }
}

module.exports = { inspectCapabilities };
