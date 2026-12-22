#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const { effectiveTrustGate } = require('./lib/lifecycle-authority.cjs');

// cwd-scoped on purpose — do NOT swap to CLAUDE_PROJECT_DIR (LES-004). A lifecycle
// root is per-package, not per-repo: packages/method and packages/cloud each own a
// .nomark/lifecycles, and re-rooting to the repo root would silently run one
// package's stages against another's state. In nomark-mono the repo-root
// .nomark/lifecycles is a symlink to packages/method's so both cwds resolve to one
// source of truth (LES-001: mirror, never copy).
const LIFECYCLES_DIR = path.join(process.cwd(), '.nomark', 'lifecycles');
const TRUST_SCORE_PATH = path.join(process.cwd(), '.nomark', 'metrics', 'trust', 'score.json');

function loadYaml(filePath) {
  let yaml;
  try {
    yaml = require('js-yaml');
  } catch {
    throw new Error('Lifecycle manifests require js-yaml. Install the reviewed js-yaml dependency in the governed project.');
  }
  return yaml.load(fs.readFileSync(filePath, 'utf8'), { filename: filePath });
}

function loadValidatedManifest(manifestPath) {
  const schemaPath = path.join(LIFECYCLES_DIR, 'schema.json');
  if (!fs.existsSync(schemaPath)) {
    throw new Error('Provide your governance owner’s reviewed Draft 2020-12 lifecycle schema at .nomark/lifecycles/schema.json before running lifecycle transitions.');
  }
  let Ajv2020;
  try {
    Ajv2020 = require('ajv/dist/2020').default;
  } catch {
    throw new Error('Manifest validation requires Ajv 8 and js-yaml. Install the reviewed validator dependencies in the governed project.');
  }
  const manifest = loadYaml(manifestPath);
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  const validate = ajv.compile(schema);
  if (!validate(manifest)) {
    throw new Error(validate.errors.map(e => `  ${e.instancePath || '/'} ${e.message}`).join('\n'));
  }
  return manifest;
}

function getManifestPath(name) {
  return path.join(LIFECYCLES_DIR, 'manifests', `${name}.yaml`);
}

function getInstanceDir(name, instance) {
  return path.join(LIFECYCLES_DIR, name, 'instances', instance);
}

function getStatePath(name, instance) {
  return path.join(getInstanceDir(name, instance), 'state.json');
}

function readState(name, instance) {
  const p = getStatePath(name, instance);
  if (!fs.existsSync(p)) throw new Error(`Instance '${instance}' of lifecycle '${name}' does not exist`);
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function writeState(name, instance, state) {
  const p = getStatePath(name, instance);
  const tmp = p + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n');
  fs.renameSync(tmp, p);
}

const TRUST_GRAPH_PATH = path.join(process.cwd(), '.nomark', 'metrics', 'trust', 'graph.json');

function logBreach(severity, penalty, lifecycle, stage, instance, description) {
  const scoreData = JSON.parse(fs.readFileSync(TRUST_SCORE_PATH, 'utf8'));
  const oldScore = scoreData.current;
  scoreData.current = Math.min(1, Math.max(0, oldScore + penalty)); // canonical [0,1] (constitutional-stack fix #1)
  scoreData.lifetime.breaches[severity] = (scoreData.lifetime.breaches[severity] || 0) + 1;
  scoreData.last_updated = now();
  fs.writeFileSync(TRUST_SCORE_PATH, JSON.stringify(scoreData, null, 2) + '\n');

  try {
    const graph = JSON.parse(fs.readFileSync(TRUST_GRAPH_PATH, 'utf8'));
    if (graph.sessions && graph.sessions.length > 0) {
      const session = graph.sessions[graph.sessions.length - 1];
      session.events.push({
        type: 'breach',
        severity,
        penalty,
        lifecycle,
        stage,
        instance,
        description,
        timestamp: now(),
        score_before: oldScore,
        score_after: scoreData.current
      });
      session.end_score = scoreData.current;
      fs.writeFileSync(TRUST_GRAPH_PATH, JSON.stringify(graph, null, 2) + '\n');
    }
  } catch {}

  console.error(`BREACH ${severity} (${penalty}): ${description}`);
  console.error(`  Trust: ${oldScore} → ${scoreData.current}`);
}

function readTrustScore() {
  try {
    const data = JSON.parse(fs.readFileSync(TRUST_SCORE_PATH, 'utf8'));
    if (typeof data.current === 'number') return data.current;
    if (typeof data.score === 'number') return data.score;
    return null;
  } catch {
    return null;
  }
}

function handleHandoff(sourceManifest, sourceStage, sourceState, sourceInstanceDir) {
  if (!sourceStage.handoff_to) return;

  const [targetLifecycle, targetStageId] = sourceStage.handoff_to.split('.');
  const targetManifestPath = getManifestPath(targetLifecycle);

  if (!fs.existsSync(targetManifestPath)) {
    console.log(`  Handoff target manifest '${targetLifecycle}' not found — skipping handoff`);
    return;
  }

  const targetManifest = loadValidatedManifest(targetManifestPath);
  const targetStageIdx = findStageIndex(targetManifest, targetStageId);
  if (targetStageIdx < 0) {
    console.log(`  Handoff target stage '${targetStageId}' not found in '${targetLifecycle}' — skipping handoff`);
    return;
  }

  const targetInstance = sourceState._handoff_instance || `${sourceState.instance}-handoff-${Date.now()}`;
  const targetInstanceDir = getInstanceDir(targetLifecycle, targetInstance);
  const targetStatePath = getStatePath(targetLifecycle, targetInstance);

  const artifactsToCopy = (sourceStage.artifacts || []).map(a => a.name);
  const artifactsTransferred = [];

  if (!fs.existsSync(targetStatePath)) {
    fs.mkdirSync(path.join(targetInstanceDir, 'artifacts'), { recursive: true });

    const stages = [];
    for (let i = 0; i <= targetStageIdx; i++) {
      const stage = targetManifest.stages[i];
      if (i < targetStageIdx) {
        stages.push({
          id: stage.id,
          entered_at: now(),
          completed_at: now(),
          advanced_by: 'handoff',
          handoff_skipped: true
        });
      } else {
        stages.push({
          id: stage.id,
          entered_at: now(),
          completed_at: null,
          advanced_by: 'handoff'
        });
      }
    }

    const targetState = {
      lifecycle: targetLifecycle,
      instance: targetInstance,
      current_stage: targetStageId,
      created_at: now(),
      stages,
      gate_decisions: [],
      artifacts: {},
      handoff_from: {
        lifecycle: sourceState.lifecycle,
        stage: sourceStage.id,
        instance: sourceState.instance,
        timestamp: now(),
        artifacts_transferred: []
      }
    };

    for (const name of artifactsToCopy) {
      const src = path.join(sourceInstanceDir, 'artifacts', name);
      if (fs.existsSync(src)) {
        fs.copyFileSync(src, path.join(targetInstanceDir, 'artifacts', name));
        artifactsTransferred.push(name);
      }
    }
    targetState.handoff_from.artifacts_transferred = artifactsTransferred;

    writeState(targetLifecycle, targetInstance, targetState);
    console.log(`  Handoff: created '${targetLifecycle}/${targetInstance}' at stage '${targetStageId}'`);
    if (artifactsTransferred.length > 0) {
      console.log(`  Artifacts transferred: ${artifactsTransferred.join(', ')}`);
    }
  } else {
    console.log(`  Handoff: target instance '${targetInstance}' already exists — skipping creation`);
  }

  sourceState.handoff_to = {
    lifecycle: targetLifecycle,
    stage: targetStageId,
    instance: targetInstance,
    timestamp: now(),
    artifacts_transferred: artifactsTransferred
  };
}

// ── Criterion grammar (F-097) ────────────────────────────────────────────────
//
// Until F-097 this evaluator understood two kinds — `artifact:` and `trust >= `
// — and ended with `return { passed: true }`. Every other string a manifest
// author wrote therefore PASSED without being evaluated. That was not
// theoretical: the shipped design.yaml declares `precondition:solution-approved`
// and `precondition:no-governance-doc`, and both waved every instance through,
// while its three `artifact:X OR artifact:Y` criteria could never pass because
// the whole string was read as one filename.
//
// The grammar below is closed, and the default is now DENY —
// docs/reference/fail-closed-evaluation.md item 4: a gate that reads "I could
// not evaluate this" as "this rule does not apply" is a gate an author (or an
// attacker) can trip on purpose, by typo or by design.
//
//   artifact:<name>        the instance produced that artifact
//   check:<id>             a registered command exited 0  (the executable gate)
//   precondition:<id>      a registered predicate holds before the stage starts
//   trust >= <n>           the trust score clears the CHARTER XI threshold
//   <a> OR <b>             disjunction over any of the above
//   optional:<criterion>   advisory — records `skipped`, never blocks
//
// Anti-weakening (checklist item 6): `optional:` may not wrap `check:`. An
// optional executable gate is not a gate, and allowing it would hand every
// stage author a one-word opt-out of the only criterion kind that runs code.

const OPTIONAL_PREFIX = 'optional:';
const OR_SEPARATOR = / OR /;
// One regex for the trust atom so every spacing the schema pattern admits
// ("trust >= 0.5", "trust>=0.5", "trust >=0.5") reaches the same evaluator.
const TRUST_ATOM = /^trust\s*>=\s*/;

// Checklist item 1 (docs/reference/fail-closed-evaluation.md): reject oversized
// input BEFORE evaluating it, at the same 4096 bytes buzz's filter.rs caps at.
// A criterion is a short declarative string — the longest one this repo ships is
// under 80 bytes — so anything near the cap is a mistake or an attempt to make
// the evaluator the expensive part of a stage transition. The schema carries the
// same ceiling as a maxLength, so a manifest that declares one fails validation
// too; this is the guard that holds when validation is not the caller.
const MAX_CRITERION_BYTES = 4096;

let checkRegistryModule = null;
function checkRegistry() {
  // Lazily required so a lifecycle that names no check never pays for it, and
  // so a broken registry surfaces as a denial at the criterion that needs it
  // rather than as a crash at module load.
  if (checkRegistryModule === null) checkRegistryModule = require('./check-registry.cjs');
  return checkRegistryModule;
}

function evaluateAtom(criterion, instanceDir, state) {
  if (criterion.startsWith('artifact:')) {
    const artifactName = criterion.slice('artifact:'.length);
    const artifactPath = path.join(instanceDir, 'artifacts', artifactName);
    if (fs.existsSync(artifactPath)) return { passed: true, criterion };
    const allArtifacts = Object.values(state.artifacts || {}).flat();
    if (allArtifacts.includes(artifactName)) return { passed: true, criterion };
    return { passed: false, criterion, reason: `artifact '${artifactName}' not found` };
  }
  if (criterion.startsWith('check:') || criterion.startsWith('precondition:')) {
    // Both resolve through the same registry: the difference is when a stage
    // asks (exit vs entry), not how the answer is obtained. The criterion
    // carries an id and never a command — see .nomark/config/implementation-gates.json.
    const id = criterion.slice(criterion.indexOf(':') + 1).trim();
    let verdict;
    try {
      verdict = checkRegistry().runCheck(id, {});
    } catch (err) {
      return { passed: false, criterion, reason: `gate runner unavailable: ${err.message}` };
    }
    return {
      passed: verdict.passed,
      criterion,
      reason: verdict.passed ? undefined : verdict.reason,
      evidence: { exit_code: verdict.exit_code, duration_ms: verdict.duration_ms, output_tail: verdict.output_tail }
    };
  }
  if (TRUST_ATOM.test(criterion)) {
    const threshold = parseFloat(criterion.replace(TRUST_ATOM, ''));
    if (Number.isNaN(threshold)) {
      return { passed: false, criterion, reason: 'trust threshold is not a number (fail closed)' };
    }
    const score = readTrustScore();
    if (score === null) return { passed: false, criterion, reason: 'trust score unavailable (fail closed)' };
    if (score >= threshold) return { passed: true, criterion };
    return { passed: false, criterion, reason: `trust ${score} < ${threshold}` };
  }
  return {
    passed: false,
    criterion,
    reason: `unrecognised criterion kind — no evaluator for '${criterion}' (fail closed). Known kinds: artifact:, check:, precondition:, trust >= , with OR and optional:`
  };
}

function evaluateCriterion(criterion, instanceDir, state) {
  if (typeof criterion !== 'string' || criterion.trim() === '') {
    return { passed: false, criterion, reason: 'empty criterion (fail closed)' };
  }
  const bytes = Buffer.byteLength(criterion, 'utf8');
  if (bytes > MAX_CRITERION_BYTES) {
    return {
      passed: false,
      criterion: `${criterion.slice(0, 60)}…`,
      reason: `criterion is ${bytes} bytes, over the ${MAX_CRITERION_BYTES}-byte cap — denied unevaluated (fail closed)`
    };
  }
  const trimmed = criterion.trim();

  if (trimmed.startsWith(OPTIONAL_PREFIX)) {
    const inner = trimmed.slice(OPTIONAL_PREFIX.length).trim();
    if (inner.startsWith('check:') || inner.startsWith('precondition:')) {
      // Refused, not silently honoured: a manifest that tries this is asserting
      // a gate and disarming it in the same line, and the safe reading of an
      // ambiguous rule is the restrictive one.
      return {
        passed: false,
        criterion,
        reason: 'optional: may not wrap an executable gate — an optional check is not a check (anti-weakening)'
      };
    }
    // Only a single artifact: or trust atom may be optional. Anything else —
    // a nested optional:, an OR chain, an unknown kind — would otherwise be
    // evaluated as an unmet atom and pass as "skipped", which is the same
    // disarm through a side door.
    const optionalInner = inner.trim();
    const normalizedOptionalInner = optionalInner.replace(/\s+/g, ' ');
    const optionalCriterion = optionalInner.startsWith('artifact:') ? optionalInner : normalizedOptionalInner;
    if (!(optionalCriterion.startsWith('artifact:') || TRUST_ATOM.test(optionalCriterion)) || OR_SEPARATOR.test(optionalCriterion)) {
      return {
        passed: false,
        criterion,
        reason: `optional: may only wrap a single artifact: or trust >= atom — '${optionalCriterion}' is not one (fail closed)`
      };
    }
    const result = evaluateAtom(optionalCriterion, instanceDir, state);
    return { passed: true, criterion, skipped: !result.passed, reason: result.passed ? undefined : `optional, unmet: ${result.reason}` };
  }

  if (OR_SEPARATOR.test(trimmed)) {
    const branches = trimmed.split(OR_SEPARATOR).map(s => s.trim()).filter(Boolean);
    const results = branches.map(b => evaluateAtom(b, instanceDir, state));
    const winner = results.find(r => r.passed);
    if (winner) return { passed: true, criterion, satisfied_by: winner.criterion };
    return {
      passed: false,
      criterion,
      reason: `no branch satisfied: ${results.map(r => `${r.criterion} (${r.reason})`).join('; ')}`
    };
  }

  return evaluateAtom(trimmed, instanceDir, state);
}

function evaluateCriteria(criteria, instanceDir, state) {
  // An empty list legitimately passes a stage, so a missing or malformed list
  // must never be read as one.
  if (!Array.isArray(criteria)) {
    return [{ passed: false, criterion: String(criteria), reason: 'criteria list is not an array (fail closed)' }];
  }
  try {
    return criteria.map(c => evaluateCriterion(c, instanceDir, state));
  } catch (err) {
    // Checklist item 4: an evaluation that threw is not a criterion that passed,
    // and it is not one to skip past either. The whole set is denied, so a single
    // provoked throw cannot leave the criteria evaluated before it standing as
    // the stage's verdict.
    return [{
      passed: false,
      criterion: '(criteria set)',
      reason: `evaluation error — the whole criteria set is denied (fail closed): ${err.message}`
    }];
  }
}

function findStageIndex(manifest, stageId) {
  return manifest.stages.findIndex(s => s.id === stageId);
}

function now() {
  return new Date().toISOString();
}

function cmdStart(name, instance) {
  const manifestPath = getManifestPath(name);
  if (!fs.existsSync(manifestPath)) {
    console.error(`Manifest not found: ${manifestPath}`);
    process.exit(1);
  }

  let manifest;
  try {
    manifest = loadValidatedManifest(manifestPath);
  } catch (error) {
    console.error(`Manifest validation failed:\n${error.message}`);
    process.exit(1);
  }

  const instanceDir = getInstanceDir(name, instance);
  const statePath = getStatePath(name, instance);
  if (fs.existsSync(statePath)) {
    console.error(`Instance '${instance}' already exists for lifecycle '${name}'`);
    process.exit(1);
  }

  const firstStage = manifest.stages[0].id;

  fs.mkdirSync(path.join(instanceDir, 'artifacts'), { recursive: true });

  const state = {
    lifecycle: name,
    instance,
    current_stage: firstStage,
    created_at: now(),
    stages: [{
      id: firstStage,
      entered_at: now(),
      completed_at: null,
      advanced_by: 'manual'
    }],
    gate_decisions: [],
    artifacts: {}
  };

  writeState(name, instance, state);
  console.log(`Lifecycle '${name}' instance '${instance}' started at stage '${firstStage}'`);
}

function cmdComplete(name, instance) {
  const manifest = loadValidatedManifest(getManifestPath(name));
  const state = readState(name, instance);
  const instanceDir = getInstanceDir(name, instance);
  const currentIdx = findStageIndex(manifest, state.current_stage);
  const currentStage = manifest.stages[currentIdx];

  const results = evaluateCriteria(currentStage.exit_criteria, instanceDir, state);
  const failures = results.filter(r => !r.passed);

  if (failures.length > 0) {
    console.log(`Exit criteria NOT met for stage '${state.current_stage}':`);
    failures.forEach(f => console.log(`  FAIL: ${f.criterion} — ${f.reason}`));
    process.exit(1);
  }

  const declaredArtifacts = currentStage.artifacts || [];
  const missingArtifacts = declaredArtifacts.filter(a =>
    !fs.existsSync(path.join(instanceDir, 'artifacts', a.name))
  );
  if (missingArtifacts.length > 0) {
    console.log(`Declared artifacts missing for stage '${state.current_stage}':`);
    missingArtifacts.forEach(a => console.log(`  MISSING: ${a.name}`));
    process.exit(1);
  }

  const stageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
  if (stageEntry) stageEntry.completed_at = now();

  state.artifacts[state.current_stage] = declaredArtifacts.map(a => a.name);

  handleHandoff(manifest, currentStage, state, instanceDir);
  writeState(name, instance, state);

  const nextIdx = currentIdx + 1;
  if (nextIdx < manifest.stages.length) {
    const nextStage = manifest.stages[nextIdx];
    const entryResults = evaluateCriteria(nextStage.entry_criteria, instanceDir, state);
    const entryFailures = entryResults.filter(r => !r.passed);
    if (entryFailures.length === 0) {
      console.log(`Stage '${state.current_stage}' completed. Next stage '${nextStage.id}' is ready.`);
    } else {
      console.log(`Stage '${state.current_stage}' completed. Next stage '${nextStage.id}' entry criteria not yet met.`);
    }
  } else {
    console.log(`Stage '${state.current_stage}' completed. Lifecycle complete.`);
  }
}

function cmdAdvance(name, instance, advancedBy = 'manual') {
  const manifest = loadValidatedManifest(getManifestPath(name));
  const state = readState(name, instance);
  const instanceDir = getInstanceDir(name, instance);
  const currentIdx = findStageIndex(manifest, state.current_stage);
  const currentStage = manifest.stages[currentIdx];

  const exitResults = evaluateCriteria(currentStage.exit_criteria, instanceDir, state);
  const exitFailures = exitResults.filter(r => !r.passed);
  if (exitFailures.length > 0) {
    console.log(`Exit criteria NOT met for stage '${state.current_stage}':`);
    exitFailures.forEach(f => console.log(`  FAIL: ${f.criterion} — ${f.reason}`));
    process.exit(1);
  }

  const nextIdx = currentIdx + 1;
  if (nextIdx >= manifest.stages.length) {
    const stageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
    if (stageEntry) stageEntry.completed_at = now();
    state.artifacts[state.current_stage] = (currentStage.artifacts || []).map(a => a.name);
    handleHandoff(manifest, currentStage, state, instanceDir);
    writeState(name, instance, state);
    console.log(`Stage '${state.current_stage}' completed. Lifecycle '${name}' is complete.`);
    return;
  }

  const nextStage = manifest.stages[nextIdx];

  const entryResults = evaluateCriteria(nextStage.entry_criteria, instanceDir, state);
  const entryFailures = entryResults.filter(r => !r.passed);
  if (entryFailures.length > 0) {
    console.log(`Entry criteria NOT met for stage '${nextStage.id}':`);
    entryFailures.forEach(f => console.log(`  FAIL: ${f.criterion} — ${f.reason}`));
    process.exit(1);
  }

  // Anti-weakening union (BZ-010): the manifest's number is a floor to raise,
  // never a ceiling to obey. A stage cannot gate below the CHARTER XI.3 minimum
  // for what its own declared skills do. The clamp is announced, not silent —
  // a policy that looks obeyed and is not is worse than one that fails loudly.
  const gate = effectiveTrustGate(nextStage);
  if (gate.clamped) {
    console.log(
      `  Gate raised: stage '${nextStage.id}' declares trust_gate ${gate.declared === null ? '(none)' : gate.declared} ` +
      `but lists skill '${gate.binding.skill}' — ${gate.binding.action} needs ${gate.binding.minLevel} ` +
      `(CHARTER XI.3), so the effective gate is ${gate.effective}. A manifest may tighten a gate, never loosen one.`
    );
  }
  if (typeof nextStage.trust_gate === 'number' || gate.effective > 0) {
    const trustScore = readTrustScore();
    if (trustScore === null) {
      console.log(`Owner approval required: trust score unavailable (fail closed) for gate ${gate.effective}`);
      state._pending_gate = { stage: nextStage.id, threshold: gate.effective };
      writeState(name, instance, state);
      process.exit(1);
    }
    if (trustScore < gate.effective) {
      console.log(`Owner approval required: trust ${trustScore} < gate ${gate.effective}`);
      state._pending_gate = { stage: nextStage.id, threshold: gate.effective };
      writeState(name, instance, state);
      process.exit(1);
    }
    state.gate_decisions.push({
      stage: nextStage.id,
      type: 'auto_approved',
      trust_at_decision: trustScore,
      gate_threshold: gate.effective,
      gate_declared: gate.declared,
      timestamp: now(),
      source: 'cli'
    });
  }

  const stageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
  if (stageEntry) stageEntry.completed_at = now();
  state.artifacts[state.current_stage] = (currentStage.artifacts || []).map(a => a.name);

  handleHandoff(manifest, currentStage, state, instanceDir);

  state.stages.push({
    id: nextStage.id,
    entered_at: now(),
    completed_at: null,
    advanced_by: advancedBy
  });
  state.current_stage = nextStage.id;
  delete state._pending_gate;

  writeState(name, instance, state);
  console.log(`Advanced to stage '${nextStage.id}'`);
  if (typeof nextStage.trust_gate === 'number' || gate.effective > 0) {
    const declared = gate.clamped ? ` (manifest declared ${gate.declared === null ? 'none' : gate.declared})` : '';
    console.log(`  Trust gate: ${gate.effective}${declared} (auto-approved at ${readTrustScore()})`);
  }
}

function cmdApprove(name, instance) {
  const state = readState(name, instance);
  const manifest = loadValidatedManifest(getManifestPath(name));
  const currentIdx = findStageIndex(manifest, state.current_stage);

  if (!state._pending_gate) {
    const nextIdx = currentIdx + 1;
    if (nextIdx >= manifest.stages.length) {
      console.log('No pending trust gate to approve');
      process.exit(1);
    }
    const nextStage = manifest.stages[nextIdx];
    // Same union as cmdAdvance: a stage with no declared gate can still carry
    // one raised by its own skills, and "no gate declared" must not read as
    // "nothing to approve" when CHARTER XI.3 says otherwise.
    if (typeof nextStage.trust_gate !== 'number' && effectiveTrustGate(nextStage).effective === 0) {
      console.log('No pending trust gate to approve');
      process.exit(1);
    }
  }

  const pending = state._pending_gate;
  const trustScore = readTrustScore();

  state.gate_decisions.push({
    stage: pending ? pending.stage : manifest.stages[currentIdx + 1].id,
    type: 'owner_approval',
    trust_at_decision: trustScore,
    gate_threshold: pending
      ? pending.threshold
      : effectiveTrustGate(manifest.stages[currentIdx + 1]).effective,
    timestamp: now(),
    source: 'cli'
  });

  const nextStage = manifest.stages[currentIdx + 1];
  const currentStage = manifest.stages[currentIdx];

  const stageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
  if (stageEntry) stageEntry.completed_at = now();
  state.artifacts[state.current_stage] = (currentStage.artifacts || []).map(a => a.name);

  state.stages.push({
    id: nextStage.id,
    entered_at: now(),
    completed_at: null,
    advanced_by: 'owner_approval'
  });
  state.current_stage = nextStage.id;
  delete state._pending_gate;

  writeState(name, instance, state);
  console.log(`Owner approved. Advanced to stage '${nextStage.id}'`);
}

function cmdStatus(filterName) {
  const manifestsDir = path.join(LIFECYCLES_DIR, 'manifests');
  if (!fs.existsSync(manifestsDir)) {
    console.log('No lifecycles configured');
    return;
  }

  const rows = [];
  const entries = fs.readdirSync(LIFECYCLES_DIR).filter(d => {
    const p = path.join(LIFECYCLES_DIR, d, 'instances');
    return fs.existsSync(p) && fs.statSync(p).isDirectory();
  });

  for (const lcName of entries) {
    if (filterName && lcName !== filterName) continue;
    const instancesDir = path.join(LIFECYCLES_DIR, lcName, 'instances');
    if (!fs.existsSync(instancesDir)) continue;
    for (const inst of fs.readdirSync(instancesDir)) {
      try {
        const state = readState(lcName, inst);
        const currentStageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
        let timeInStage = 'N/A';
        if (currentStageEntry) {
          const entered = new Date(currentStageEntry.entered_at);
          const diff = Date.now() - entered.getTime();
          const mins = Math.floor(diff / 60000);
          const hrs = Math.floor(mins / 60);
          timeInStage = hrs > 0 ? `${hrs}h ${mins % 60}m` : `${mins}m`;
        }

        let displayStage = state.current_stage;
        let gateStatus = 'unknown';
        try {
          const manifest = loadYaml(getManifestPath(lcName));
          const idx = findStageIndex(manifest, state.current_stage);
          const stage = manifest.stages[idx];
          if (stage) {
            gateStatus = 'none';
            if (typeof stage.trust_gate === 'number') {
              const gd = state.gate_decisions.find(g => g.stage === state.current_stage);
              if (state._pending_gate) gateStatus = 'pending';
              else if (gd) gateStatus = `${gd.type} (${gd.trust_at_decision})`;
            }
            if (idx === manifest.stages.length - 1 && state.stages.every(s => s.completed_at !== null)) {
              displayStage = 'COMPLETE';
            }
          }
        } catch (error) {
          console.error(`Cannot read lifecycle manifest for '${lcName}': ${error.message}`);
        }
        rows.push({ lifecycle: lcName, instance: inst, stage: displayStage, timeInStage, gateStatus });
      } catch {}
    }
  }

  if (rows.length === 0) {
    console.log(filterName ? `No instances for lifecycle '${filterName}'` : 'No active lifecycle instances');
    return;
  }

  console.log('| Lifecycle | Instance | Stage | Time in Stage | Gate Status |');
  console.log('|-----------|----------|-------|---------------|-------------|');
  for (const r of rows) {
    console.log(`| ${r.lifecycle} | ${r.instance} | ${r.stage} | ${r.timeInStage} | ${r.gateStatus} |`);
  }
}

function cmdSkipTo(name, instance, targetStageId) {
  const manifest = loadValidatedManifest(getManifestPath(name));
  const state = readState(name, instance);
  const currentIdx = findStageIndex(manifest, state.current_stage);
  const targetIdx = findStageIndex(manifest, targetStageId);

  if (targetIdx < 0) {
    console.error(`Stage '${targetStageId}' not found in manifest`);
    process.exit(1);
  }

  if (targetIdx <= currentIdx) {
    console.error(`Cannot skip backwards (current: ${state.current_stage}, target: ${targetStageId})`);
    process.exit(1);
  }

  if (targetIdx === currentIdx + 1) {
    console.log('Target is the next stage — use advance instead');
    process.exit(1);
  }

  const skippedStages = manifest.stages.slice(currentIdx + 1, targetIdx).map(s => s.id);
  logBreach('S2', -0.4, name, state.current_stage, instance,
    `Stage skip attempted: tried to jump from '${state.current_stage}' to '${targetStageId}', skipping: ${skippedStages.join(', ')}`);

  console.log(`BLOCKED: Stage skip detected. Cannot jump from '${state.current_stage}' to '${targetStageId}'`);
  console.log(`  Skipped stages: ${skippedStages.join(', ')}`);
  console.log(`  Breach: S2 (-0.4) logged to trust graph`);
  process.exit(1);
}

function cmdForceComplete(name, instance) {
  const manifest = loadValidatedManifest(getManifestPath(name));
  const state = readState(name, instance);
  const instanceDir = getInstanceDir(name, instance);
  const currentIdx = findStageIndex(manifest, state.current_stage);
  const currentStage = manifest.stages[currentIdx];

  const results = evaluateCriteria(currentStage.exit_criteria, instanceDir, state);
  const failures = results.filter(r => !r.passed);

  if (failures.length > 0) {
    logBreach('S3', -0.5, name, state.current_stage, instance,
      `False exit criteria: stage '${state.current_stage}' force-completed with unmet criteria: ${failures.map(f => f.criterion).join(', ')}`);

    console.log(`BREACH: Force-completing stage '${state.current_stage}' with unmet exit criteria`);
    console.log(`  Unmet: ${failures.map(f => f.criterion).join(', ')}`);
    console.log(`  Breach: S3 (-0.5) logged to trust graph`);
  }

  const stageEntry = state.stages.find(s => s.id === state.current_stage && !s.completed_at);
  if (stageEntry) stageEntry.completed_at = now();
  state.artifacts[state.current_stage] = (currentStage.artifacts || []).map(a => a.name);
  writeState(name, instance, state);
  console.log(`Stage '${state.current_stage}' force-completed (breach logged if criteria unmet)`);
}

function cmdArtifacts(name, instance) {
  const state = readState(name, instance);
  const instanceDir = getInstanceDir(name, instance);

  console.log(`Artifacts for ${name}/${instance}:`);
  for (const [stageId, artifacts] of Object.entries(state.artifacts || {})) {
    const stageEntry = state.stages.find(s => s.id === stageId);
    const ts = stageEntry ? stageEntry.completed_at : 'unknown';
    for (const a of artifacts) {
      const exists = fs.existsSync(path.join(instanceDir, 'artifacts', a));
      console.log(`  ${a} — stage: ${stageId}, exists: ${exists ? 'yes' : 'no'}, completed: ${ts}`);
    }
  }
}

function main() {
  const [,, command, ...args] = process.argv;

  switch (command) {
  case 'start':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs start {name} {instance}'); process.exit(1); }
    cmdStart(args[0], args[1]);
    break;
  case 'complete':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs complete {name} {instance}'); process.exit(1); }
    cmdComplete(args[0], args[1]);
    break;
  case 'advance':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs advance {name} {instance}'); process.exit(1); }
    cmdAdvance(args[0], args[1], args[2] || 'manual');
    break;
  case 'approve':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs approve {name} {instance}'); process.exit(1); }
    cmdApprove(args[0], args[1]);
    break;
  case 'status':
    cmdStatus(args[0]);
    break;
  case 'artifacts':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs artifacts {name} {instance}'); process.exit(1); }
    cmdArtifacts(args[0], args[1]);
    break;
  case 'skip-to':
    if (args.length < 3) { console.log('Usage: lifecycle-engine.cjs skip-to {name} {instance} {target-stage}'); process.exit(1); }
    cmdSkipTo(args[0], args[1], args[2]);
    break;
  case 'force-complete':
    if (args.length < 2) { console.log('Usage: lifecycle-engine.cjs force-complete {name} {instance}'); process.exit(1); }
    cmdForceComplete(args[0], args[1]);
    break;
  default:
    console.log('Usage: lifecycle-engine.cjs {start|complete|advance|approve|status|artifacts|skip-to|force-complete} [args...]');
    process.exit(1);
  }
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { evaluateCriterion, evaluateCriteria, loadYaml, MAX_CRITERION_BYTES };
