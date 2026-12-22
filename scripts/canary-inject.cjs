const fs = require('node:fs');
const path = require('node:path');
const { generateToken, CANARY_REGEX } = require('./canary-token.cjs');

function detectFormat(filepath) {
  const ext = path.extname(filepath).toLowerCase();
  if (ext === '.json') return 'json';
  if (ext === '.jsonl' || ext === '.ndjson') return 'jsonl';
  return 'text'; // .md, .markdown, .txt, unknown — line-based prepend
}

function hasCanaryText(content) {
  const firstLine = content.split('\n', 1)[0].trim();
  return CANARY_REGEX.test(firstLine);
}

function hasCanaryJson(content) {
  try {
    const obj = JSON.parse(content);
    return obj !== null && typeof obj === 'object' && !Array.isArray(obj)
      && typeof obj._canary === 'string' && CANARY_REGEX.test(obj._canary);
  } catch {
    return false;
  }
}

function hasCanaryJsonl(content) {
  const firstLine = content.split('\n').find((l) => l.trim().length > 0);
  if (!firstLine) return false;
  try {
    const obj = JSON.parse(firstLine.trim());
    return obj !== null && typeof obj === 'object' && !Array.isArray(obj)
      && typeof obj._canary === 'string' && CANARY_REGEX.test(obj._canary);
  } catch {
    return false;
  }
}

function prepend(filepath) {
  const content = fs.readFileSync(filepath, 'utf8');
  const format = detectFormat(filepath);

  if (format === 'text') {
    if (hasCanaryText(content)) return;
    const token = generateToken(content);
    fs.writeFileSync(filepath, `${token}\n${content}`);
    return;
  }

  if (format === 'json') {
    if (hasCanaryJson(content)) return;
    let obj;
    try {
      obj = JSON.parse(content);
    } catch {
      // Malformed JSON — don't silently rewrite. Skip and let producer/CI catch it.
      return;
    }
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) return;
    // Strip any existing (invalid) _canary so the new token actually lands first.
    // Without this, `{_canary: token, ...obj}` is overridden by obj._canary
    // when obj already has the key (spread-order semantics).
    const { _canary: _ignored, ...rest } = obj;
    const token = generateToken(content);
    const stamped = { _canary: token, ...rest };
    // Preserve trailing newline if original had one
    const tail = content.endsWith('\n') ? '\n' : '';
    fs.writeFileSync(filepath, JSON.stringify(stamped, null, 2) + tail);
    return;
  }

  if (format === 'jsonl') {
    if (hasCanaryJsonl(content)) return;
    const token = generateToken(content);
    const canaryRecord = JSON.stringify({ _canary: token, _record_type: 'canary' });
    const sep = content.length > 0 && !content.startsWith('\n') ? '\n' : '';
    fs.writeFileSync(filepath, canaryRecord + sep + content);
    return;
  }
}

function cliMain(argv) {
  const files = [];
  let quiet = false;
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--quiet') quiet = true;
    else files.push(a);
  }
  if (files.length === 0) {
    console.error('usage: canary-inject.cjs <filepath> [<filepath>...] [--quiet]');
    process.exit(2);
  }
  let errors = 0;
  for (const f of files) {
    try {
      prepend(f);
      if (!quiet) console.error(`canary-inject: ${f}`);
    } catch (err) {
      errors++;
      console.error(`canary-inject: WARN ${f}: ${err.message}`);
    }
  }
  process.exit(errors > 0 ? 1 : 0);
}

if (require.main === module) {
  cliMain(process.argv);
}

module.exports = { prepend, detectFormat };
