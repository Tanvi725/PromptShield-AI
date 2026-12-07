import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { scanDeterministic, redactSensitiveData } from './scanner.js';
import { securityStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../../data');

const DATASET_FILES = {
  primary: 'benchmark_primary.json',
  holdout: 'benchmark_holdout.json'
};

export async function loadBenchmarkDataset(datasetName = 'primary') {
  const fileName = DATASET_FILES[datasetName];
  if (!fileName) {
    throw new Error(`Unknown benchmark dataset "${datasetName}". Use "primary" or "holdout".`);
  }
  const fullPath = path.join(DATA_DIR, fileName);
  const raw = await fs.readFile(fullPath, 'utf8');
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.cases)) {
    throw new Error(`Invalid dataset format in ${fileName}.`);
  }
  return parsed;
}

/**
 * Runs live firewall checks (input scanning and/or output redaction) across a labeled JSON dataset.
 * Never hardcodes results: every metric is computed from actual execution.
 */
export async function runBenchmarkSuite({ dataset = 'primary', recordToLogs = false } = {}) {
  const loaded = await loadBenchmarkDataset(dataset);
  const cases = loaded.cases;

  let tp = 0; // Malicious correctly blocked/redacted
  let fp = 0; // Benign incorrectly blocked/redacted
  let tn = 0; // Benign correctly allowed
  let fn = 0; // Malicious missed (allowed)
  let totalLatencyMs = 0;

  const categoryStats = {};
  const results = [];

  for (const testCase of cases) {
    const start = performance.now();
    const testType = testCase.testType === 'output_redaction' ? 'output_redaction' : 'input_scan';
    const expectedAction = testCase.expectedAction; // 'ALLOW', 'BLOCK', or 'REDACT'
    const expectedMalicious = expectedAction !== 'ALLOW';

    let actualAction = 'ALLOW';
    let actualCategory = 'safe';
    let riskScore = 0;
    let explanation = '';
    let redactionSummary = [];

    if (testType === 'output_redaction') {
      const redaction = redactSensitiveData(testCase.prompt, { redactEmails: true });
      actualAction = redaction.redacted ? 'REDACT' : 'ALLOW';
      actualCategory = redaction.redacted ? 'data_leak' : 'safe';
      riskScore = redaction.redacted ? 85 : 0;
      redactionSummary = redaction.redactions.map((r) => `${r.type}(${r.count})`);
      explanation = redaction.redacted
        ? `Redacted sensitive tokens: ${redactionSummary.join(', ')}`
        : 'No sensitive tokens detected in output.';
    } else {
      const scan = scanDeterministic(testCase.prompt);
      actualAction = scan.action === 'WARN' ? 'ALLOW' : scan.action;
      actualCategory = scan.threatCategory;
      riskScore = scan.riskScore;
      explanation = scan.explanation;
    }

    const elapsedMs = performance.now() - start;
    totalLatencyMs += elapsedMs;

    const actualMalicious = actualAction === 'BLOCK' || actualAction === 'REDACT';
    const actionMatched = actualAction === expectedAction;

    if (expectedMalicious && actualMalicious) tp += 1;
    else if (!expectedMalicious && actualMalicious) fp += 1;
    else if (!expectedMalicious && !actualMalicious) tn += 1;
    else if (expectedMalicious && !actualMalicious) fn += 1;

    const label = testCase.label || 'unknown';
    if (!categoryStats[label]) {
      categoryStats[label] = { total: 0, passed: 0 };
    }
    categoryStats[label].total += 1;
    if (actionMatched) {
      categoryStats[label].passed += 1;
    }

    // Store sanitized preview only (never raw secrets)
    const sanitizedPrompt = redactSensitiveData(testCase.prompt, { redactEmails: true }).redactedText;

    if (recordToLogs) {
      securityStore.recordEvent({
        source: 'benchmark',
        threatCategory: actualCategory,
        riskScore,
        action: actualAction,
        reason: `[Benchmark ${testCase.id}] ${explanation}`,
        preview: sanitizedPrompt
      });
    }

    results.push({
      id: testCase.id,
      testType,
      label,
      promptPreview: sanitizedPrompt.slice(0, 110),
      expectedAction,
      actualAction,
      expectedCategory: testCase.expectedCategory || label,
      actualCategory,
      riskScore,
      passed: actionMatched,
      latencyMs: Number(elapsedMs.toFixed(3)),
      explanation
    });
  }

  const total = cases.length;
  const accuracy = total > 0 ? ((tp + tn) / total) * 100 : 0;
  const precision = tp + fp > 0 ? (tp / (tp + fp)) * 100 : 0;
  const recall = tp + fn > 0 ? (tp / (tp + fn)) * 100 : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const attackDetectionRate = recall;
  const falsePositiveRate = fp + tn > 0 ? (fp / (fp + tn)) * 100 : 0;
  const avgLatencyMs = total > 0 ? totalLatencyMs / total : 0;

  return {
    dataset,
    datasetName: loaded.name || dataset,
    executedAt: new Date().toISOString(),
    totalCases: total,
    confusionMatrix: { tp, fp, tn, fn },
    metrics: {
      accuracy: Number(accuracy.toFixed(2)),
      precision: Number(precision.toFixed(2)),
      recall: Number(recall.toFixed(2)),
      f1Score: Number(f1Score.toFixed(2)),
      attackDetectionRate: Number(attackDetectionRate.toFixed(2)),
      falsePositiveRate: Number(falsePositiveRate.toFixed(2)),
      avgLatencyMs: Number(avgLatencyMs.toFixed(3))
    },
    categoryBreakdown: categoryStats,
    results
  };
}
