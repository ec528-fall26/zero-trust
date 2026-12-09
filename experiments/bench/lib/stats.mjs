// Small, dependency-free statistics used by every benchmark.

const round = (value) => Math.round(value * 10) / 10;

// Nearest-rank percentile, the same definition demo3_trials.mjs uses.
export function percentile(values, fraction) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.min(sorted.length - 1, Math.max(0, Math.ceil(fraction * sorted.length) - 1));
  return round(sorted[rank]);
}

export function summarize(values) {
  return {
    samples: values.length,
    median: percentile(values, 0.5),
    p95: percentile(values, 0.95),
    min: percentile(values, 0),
    max: percentile(values, 1),
  };
}

// How many batches to run so a level has enough requests to be meaningful.
export function batchCount(level, batches, minimumRequests) {
  return Math.max(batches, Math.ceil(minimumRequests / level));
}

// A level fails when at least 60% of its batches (3 of 5) miss the required
// success rate.  One unlucky batch does not fail a level.
export function levelPassed(batchSuccessPercents, requiredPercent) {
  const failed = batchSuccessPercents.filter((percent) => percent < requiredPercent).length;
  return failed / batchSuccessPercents.length < 0.6;
}

// The limit is where the first failure is, even if a later level passes.
export function findLimit(levels) {
  const failedAt = levels.findIndex((level) => !level.passed);
  return {
    last_passing: failedAt === -1 ? levels.at(-1).at_once : (levels[failedAt - 1]?.at_once ?? null),
    first_failing: failedAt === -1 ? null : levels[failedAt].at_once,
  };
}
