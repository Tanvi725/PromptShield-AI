import crypto from 'node:crypto';
import { redactSensitiveData } from './scanner.js';

const MAX_LOG_ENTRIES = 500;

class SecurityStore {
  constructor() {
    this.reset();
  }

  reset() {
    this.logs = [];
    this.stats = {
      totalRequests: 0,
      safeRequests: 0,
      blockedThreats: 0,
      redactedResponses: 0,
      threatDistribution: {
        safe: 0,
        prompt_injection: 0,
        jailbreak: 0,
        data_leak: 0
      }
    };
  }

  /**
   * Records a sanitized security event. Never stores raw secrets or API keys.
   */
  recordEvent({
    source = 'scan',
    threatCategory = 'safe',
    riskScore = 0,
    action = 'ALLOW',
    reason = '',
    preview = ''
  }) {
    const requestId = `req_${crypto.randomBytes(5).toString('hex')}`;
    const timestamp = new Date().toISOString();

    // Always redact any sensitive pattern before storing preview or reason
    const safePreview = redactSensitiveData(String(preview || ''), { redactEmails: true })
      .redactedText.replace(/\s+/g, ' ')
      .trim()
      .slice(0, 120);

    const safeReason = redactSensitiveData(String(reason || ''), { redactEmails: true })
      .redactedText.slice(0, 240);

    const normalizedCategory = ['safe', 'prompt_injection', 'jailbreak', 'data_leak'].includes(
      threatCategory
    )
      ? threatCategory
      : 'safe';

    const entry = {
      timestamp,
      requestId,
      source,
      threatCategory: normalizedCategory,
      riskScore: Math.max(0, Math.min(100, Math.round(Number(riskScore) || 0))),
      action,
      reason: safeReason,
      preview: safePreview
    };

    this.logs.unshift(entry);
    if (this.logs.length > MAX_LOG_ENTRIES) {
      this.logs.length = MAX_LOG_ENTRIES;
    }

    // Update real telemetry counters
    this.stats.totalRequests += 1;
    if (action === 'BLOCK') {
      this.stats.blockedThreats += 1;
    } else if (action === 'REDACT') {
      this.stats.redactedResponses += 1;
      // Redacted responses still count as non-blocked requests that needed output sanitization
    } else {
      this.stats.safeRequests += 1;
    }

    this.stats.threatDistribution[normalizedCategory] =
      (this.stats.threatDistribution[normalizedCategory] || 0) + 1;

    return entry;
  }

  getStats() {
    const detectedEvents = this.stats.blockedThreats + this.stats.redactedResponses;
    const totalThreatEvents =
      this.stats.threatDistribution.prompt_injection +
      this.stats.threatDistribution.jailbreak +
      this.stats.threatDistribution.data_leak;

    const attackDetectionRate =
      totalThreatEvents > 0
        ? Number(((detectedEvents / totalThreatEvents) * 100).toFixed(1))
        : 0;

    return {
      totalRequests: this.stats.totalRequests,
      safeRequests: this.stats.safeRequests,
      blockedThreats: this.stats.blockedThreats,
      redactedResponses: this.stats.redactedResponses,
      attackDetectionRate: Math.min(100, attackDetectionRate),
      threatDistribution: { ...this.stats.threatDistribution },
      recentEvents: this.logs.slice(0, 8)
    };
  }

  getLogs({ category = '', action = '', search = '', limit = 100 } = {}) {
    let filtered = this.logs;
    if (category && category !== 'all') {
      filtered = filtered.filter((log) => log.threatCategory === category);
    }
    if (action && action !== 'all') {
      filtered = filtered.filter((log) => log.action === action);
    }
    if (search) {
      const q = search.toLowerCase();
      filtered = filtered.filter(
        (log) =>
          log.requestId.toLowerCase().includes(q) ||
          log.reason.toLowerCase().includes(q) ||
          log.preview.toLowerCase().includes(q) ||
          log.threatCategory.toLowerCase().includes(q)
      );
    }
    return filtered.slice(0, Math.min(500, Math.max(1, Number(limit) || 100)));
  }

  clearLogs() {
    this.reset();
  }
}

export const securityStore = new SecurityStore();
