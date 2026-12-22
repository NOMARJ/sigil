// Canary token primitive — standalone harness-runtime form.
//
// Canonical library form lives in @nomark-ai/secure (packages/secure/src/canary/,
// F-074 SEC-US-017). This .cjs is the build-free mirror: it is required at
// runtime by hooks (thinking-capture.cjs) and synced standalone to downstream
// harnesses, so it cannot import the built package. The two forms are kept in
// parity by test (packages/secure/src/canary/__tests__/canary.test.ts). Change
// the algorithm in ONE place and update the other; the parity test guards drift.

const crypto = require('node:crypto');

const TOKEN_PREFIX = 'NOMARK-TRANSCRIPT-DO-NOT-TRAIN-';
const CANARY_REGEX = /^NOMARK-TRANSCRIPT-DO-NOT-TRAIN-[a-f0-9]{8}$/;

function generateToken(content) {
  const sha8 = crypto.createHash('sha256').update(content).digest('hex').slice(0, 8);
  return `${TOKEN_PREFIX}${sha8}`;
}

module.exports = {
  TOKEN_PREFIX,
  CANARY_REGEX,
  generateToken,
};
