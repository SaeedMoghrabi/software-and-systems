'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { estimateStatus } = require('./estimateStatus');

function report(condition, age, confirmations = 0, disputes = 0) {
  return {
    condition_code: condition, age_seconds: age, confirmations, disputes,
    created_at: new Date(Date.UTC(2026, 10, 26) - age * 1000),
  };
}

test('status expires at 120 minutes and ignores future reports', () => {
  assert.deepEqual(estimateStatus([report('available', 7200), report('closed', -1)]), {
    status: null, label: null, updatedAt: null, basedOnReports: 0,
  });
});

test('recency and confirmations can each change the estimate', () => {
  const newer = report('out_of_order', 60);
  assert.equal(estimateStatus([newer, report('available', 3600)]).status, 'out_of_order');
  assert.equal(estimateStatus([newer, report('available', 600, 2)]).status, 'available');
});

test('heavily disputed reports do not contribute to the estimate', () => {
  const current = report('out_of_order', 200);
  assert.deepEqual(estimateStatus([report('available', 5, 0, 4), current]), {
    status: 'out_of_order', label: 'Out of order', updatedAt: current.created_at, basedOnReports: 1,
  });
});
