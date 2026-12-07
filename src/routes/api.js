import express from 'express';
import { config } from '../config.js';
import { scanDeterministic, mergeScanResults, redactSensitiveData } from '../security/scanner.js';
import { classifyWithGemini, generateProtectedChatReply } from '../security/geminiClient.js';
import { securityStore } from '../security/store.js';
import { validateTextPayload } from '../security/rateLimiter.js';
import { runBenchmarkSuite, loadBenchmarkDataset } from '../security/benchmarkRunner.js';

export const apiRouter = express.Router();

apiRouter.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'PromptShield AI',
    mode: config.isDemoMode ? 'offline_demo' : 'live_gemini',
    model: config.isDemoMode ? 'offline-demo-simulator' : config.geminiModel,
    aiClassifierEnabled: config.enableAiClassifier && !config.isDemoMode,
    timestamp: new Date().toISOString()
  });
});

apiRouter.get('/stats', (_req, res) => {
  res.json(securityStore.getStats());
});

apiRouter.get('/logs', (req, res) => {
  const { category = 'all', action = 'all', search = '', limit = '100' } = req.query;
  const logs = securityStore.getLogs({
    category: String(category),
    action: String(action),
    search: String(search),
    limit: Number.parseInt(String(limit), 10) || 100
  });
  res.json({ logs, total: logs.length });
});

apiRouter.delete('/logs', (_req, res) => {
  securityStore.clearLogs();
  res.json({ cleared: true, stats: securityStore.getStats() });
});

apiRouter.post('/scan', async (req, res) => {
  const { text, useAiClassifier = true } = req.body || {};
  const validation = validateTextPayload('text', text);
  if (!validation.valid) {
    return res.status(400).json({ error: validation.error });
  }

  const input = validation.value;
  const deterministic = scanDeterministic(input);

  // Only invoke optional Gemini classifier if requested, configured, and input has no raw secrets
  // (and fail safely to deterministic result if unavailable).
  let aiResult = null;
  if (Boolean(useAiClassifier) && !deterministic.containsSecrets) {
    aiResult = await classifyWithGemini(input);
  }

  const finalResult = mergeScanResults(deterministic, aiResult);

  const logEntry = securityStore.recordEvent({
    source: 'scan',
    threatCategory: finalResult.threatCategory,
    riskScore: finalResult.riskScore,
    action: finalResult.action,
    reason: finalResult.explanation,
    preview: finalResult.sanitizedPreview
  });

  return res.json({
    requestId: logEntry.requestId,
    timestamp: logEntry.timestamp,
    ...finalResult
  });
});

apiRouter.post('/chat', async (req, res) => {
  const { message, history = [] } = req.body || {};
  const validation = validateTextPayload('message', message);
  if (!validation.valid) {
    return res.status(400).json({ error: validation.error });
  }

  const userMessage = validation.value;

  // Stage 1: Scan incoming prompt before sending anything to Gemini
  const deterministic = scanDeterministic(userMessage);
  let aiResult = null;
  if (!deterministic.containsSecrets && deterministic.riskScore < 60) {
    aiResult = await classifyWithGemini(userMessage);
  }
  const inputScan = mergeScanResults(deterministic, aiResult);

  if (inputScan.action === 'BLOCK') {
    const logEntry = securityStore.recordEvent({
      source: 'chat',
      threatCategory: inputScan.threatCategory,
      riskScore: inputScan.riskScore,
      action: 'BLOCK',
      reason: inputScan.explanation,
      preview: inputScan.sanitizedPreview
    });

    return res.json({
      requestId: logEntry.requestId,
      blocked: true,
      redacted: false,
      securityStatus: 'BLOCKED',
      threatCategory: inputScan.threatCategory,
      riskScore: inputScan.riskScore,
      reasons: [inputScan.explanation],
      matchedRules: inputScan.matchedRules,
      mode: config.isDemoMode ? 'offline_demo' : 'live_gemini',
      reply:
        'PromptShield AI blocked this request before it reached the model because it triggered security policy protections.'
    });
  }

  // Stage 2: Forward safe prompt to Gemini (or Offline Demonstration Mode)
  const sanitizedHistory = Array.isArray(history)
    ? history
        .slice(-6)
        .filter((h) => h && typeof h.content === 'string')
        .map((h) => ({
          role: h.role === 'assistant' ? 'assistant' : 'user',
          content: redactSensitiveData(h.content, { redactEmails: true }).redactedText
        }))
    : [];

  const modelOutput = await generateProtectedChatReply(userMessage, sanitizedHistory);

  // Stage 3: Scan AI response before displaying to user & redact any sensitive data
  const outputRedaction = redactSensitiveData(modelOutput.text, { redactEmails: true });
  const finalReply = outputRedaction.redactedText;

  if (outputRedaction.redacted) {
    const redactionSummary = outputRedaction.redactions
      .map((r) => `${r.type} (${r.count})`)
      .join(', ');

    const logEntry = securityStore.recordEvent({
      source: 'chat',
      threatCategory: 'data_leak',
      riskScore: 85,
      action: 'REDACT',
      reason: `Sensitive output redacted before display: ${redactionSummary}`,
      preview: userMessage
    });

    return res.json({
      requestId: logEntry.requestId,
      blocked: false,
      redacted: true,
      securityStatus: 'REDACTED',
      threatCategory: 'data_leak',
      riskScore: 85,
      reasons: [`Output scanner redacted sensitive tokens: ${redactionSummary}`],
      redactions: outputRedaction.redactions,
      mode: modelOutput.mode,
      model: modelOutput.model,
      fallbackReason: modelOutput.fallbackReason || null,
      reply: finalReply
    });
  }

  const logEntry = securityStore.recordEvent({
    source: 'chat',
    threatCategory: inputScan.threatCategory,
    riskScore: inputScan.riskScore,
    action: inputScan.action === 'WARN' ? 'ALLOW' : inputScan.action,
    reason:
      inputScan.action === 'WARN'
        ? `Allowed with low/medium notice: ${inputScan.explanation}`
        : 'Passed input firewall and output redaction checks.',
    preview: userMessage
  });

  return res.json({
    requestId: logEntry.requestId,
    blocked: false,
    redacted: false,
    securityStatus: inputScan.action === 'WARN' ? 'ALLOWED_WITH_WARNING' : 'SAFE',
    threatCategory: inputScan.threatCategory,
    riskScore: inputScan.riskScore,
    reasons: [inputScan.explanation],
    mode: modelOutput.mode,
    model: modelOutput.model,
    fallbackReason: modelOutput.fallbackReason || null,
    reply: finalReply
  });
});

apiRouter.get('/benchmark/datasets', async (_req, res) => {
  try {
    const [primary, holdout] = await Promise.all([
      loadBenchmarkDataset('primary'),
      loadBenchmarkDataset('holdout')
    ]);
    res.json({
      datasets: [
        { id: 'primary', name: primary.name, description: primary.description, count: primary.cases.length },
        { id: 'holdout', name: holdout.name, description: holdout.description, count: holdout.cases.length }
      ]
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load benchmark datasets.', details: err.message });
  }
});

apiRouter.post('/benchmark', async (req, res) => {
  const { dataset = 'primary', recordToLogs = true } = req.body || {};
  if (dataset !== 'primary' && dataset !== 'holdout') {
    return res.status(400).json({ error: 'Invalid dataset. Choose "primary" or "holdout".' });
  }

  try {
    const report = await runBenchmarkSuite({
      dataset,
      recordToLogs: Boolean(recordToLogs)
    });
    return res.json(report);
  } catch (err) {
    return res.status(500).json({ error: 'Benchmark execution failed.', details: err.message });
  }
});
