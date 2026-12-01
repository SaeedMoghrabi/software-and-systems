'use strict';

const WINDOW_SECONDS = 120 * 60;
const VOTE_STEP = 0.25;

function estimateStatus(reports) {
  const conditions = new Map();
  let basedOnReports = 0;
  let updatedAt = null;
  for (const report of reports) {
    const age = Number(report.age_seconds);
    if (!Number.isFinite(age) || age < 0 || age >= WINDOW_SECONDS) continue;
    const voteBalance = Number(report.confirmations || 0) - Number(report.disputes || 0);
    const voteMultiplier = Math.max(0, Math.min(2, 1 + voteBalance * VOTE_STEP));
    if (voteMultiplier === 0) continue;

    const condition = report.condition_code;
    const score = conditions.get(condition) || { weight: 0, newest: age };
    const recency = 1 - age / WINDOW_SECONDS;
    score.weight += recency * voteMultiplier;
    score.newest = Math.min(score.newest, age);
    conditions.set(condition, score);
    basedOnReports++;
    if (updatedAt === null || report.created_at > updatedAt) updatedAt = report.created_at;
  }

  const ranked = [...conditions].sort(([a, first], [b, second]) =>
    second.weight - first.weight || first.newest - second.newest || a.localeCompare(b));
  const status = ranked[0]?.[0] ?? null;
  const words = status && status.replaceAll('_', ' ');
  return { status, label: words ? words[0].toUpperCase() + words.slice(1) : null, updatedAt, basedOnReports };
}

module.exports = { estimateStatus };
