#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
'use strict';

/**
 * Calibration metrics for MEE events — confidence bands and Brier scores.
 *
 * Intent: turn calibration events into per-band accuracy and an overall Brier score.
 * An unobserved outcome has no Brier score. Preserve known false and zero.
 *
 * Pure: no fs, no module state, no process.exit. Extracted so mee-event.cjs stays
 * under its file-size ratchet ceiling; behaviour unchanged.
 */

function computeCalibrationMetrics(calibrationEvents) {
  const observations = Array.isArray(calibrationEvents) ? calibrationEvents.filter(event =>
    event && Number.isFinite(event.confidence) && event.confidence >= 0 && event.confidence <= 1 &&
    [true, false, 0, 1].includes(event.actual_outcome)) : [];
  if (observations.length === 0) return { n: 0, bands: {}, overall_brier: null };

  // Confidence bands: [0–20%), [20–40%), [40–60%), [60–80%), [80–100%]
  const bands = {
    '0-20': { count: 0, accuracy: 0, brier_sum: 0 },
    '20-40': { count: 0, accuracy: 0, brier_sum: 0 },
    '40-60': { count: 0, accuracy: 0, brier_sum: 0 },
    '60-80': { count: 0, accuracy: 0, brier_sum: 0 },
    '80-100': { count: 0, accuracy: 0, brier_sum: 0 }
  };

  let totalBrierSum = 0;

  for (const event of observations) {
    const confidence = event.confidence;
    const outcome = event.actual_outcome ? 1 : 0;
    const brierScore = Math.pow(confidence - outcome, 2);

    totalBrierSum += brierScore;

    // Determine band
    let band;
    if (confidence < 0.2) band = '0-20';
    else if (confidence < 0.4) band = '20-40';
    else if (confidence < 0.6) band = '40-60';
    else if (confidence < 0.8) band = '60-80';
    else band = '80-100';

    bands[band].count++;
    bands[band].accuracy += outcome;
    bands[band].brier_sum += brierScore;
  }

  // Compute band metrics
  const bandMetrics = {};
  for (const [bandName, bandData] of Object.entries(bands)) {
    if (bandData.count > 0) {
      bandMetrics[bandName] = {
        n: bandData.count,
        accuracy: Math.round((bandData.accuracy / bandData.count) * 1000) / 1000,
        brier_score: Math.round((bandData.brier_sum / bandData.count) * 1000) / 1000
      };
    }
  }

  return {
    n: observations.length,
    bands: bandMetrics,
    overall_brier: Math.round((totalBrierSum / observations.length) * 1000) / 1000
  };
}

module.exports = { computeCalibrationMetrics };
