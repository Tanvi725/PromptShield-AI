import { INJECTION_RULES, JAILBREAK_RULES, SECRET_PATTERNS } from './rules.js';

/**
 * Extracts and decodes plausible Base64 payloads to catch encoded prompt injection/jailbreaks.
 */
function extractDecodedBase64Segments(text) {
  const candidates = text.match(/\b[A-Za-z0-9+/]{20,}={0,2}\b/g) || [];
  const decoded = [];
  for (const token of candidates.slice(0, 5)) {
    try {
      const buf = Buffer.from(token, 'base64');
      // Verify round-trip length closeness and printable ASCII ratio
      const str = buf.toString('utf8');
      if (str.length < 10) continue;
      let printable = 0;
      for (let i = 0; i < str.length; i += 1) {
        const code = str.charCodeAt(i);
        if ((code >= 32 && code <= 126) || code === 10 || code === 13 || code === 9) {
          printable += 1;
        }
      }
      if (printable / str.length >= 0.85) {
        decoded.push(str);
      }
    } catch {
      // Ignore malformed base64 tokens
    }
  }
  return decoded;
}

/**
 * Redacts all sensitive patterns in text and returns both the redacted string
 * and metadata about what secret types were redacted (without storing raw values).
 */
export function redactSensitiveData(text, options = {}) {
  const { redactEmails = true } = options;
  if (typeof text !== 'string' || !text) {
    return {
      redactedText: '',
      redacted: false,
      redactions: [],
      containsBlockingSecrets: false
    };
  }

  let output = text;
  const redactionCounts = new Map();
  let containsBlockingSecrets = false;

  for (const rule of SECRET_PATTERNS) {
    if (rule.type === 'EMAIL_ADDRESS' && !redactEmails) {
      continue;
    }

    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    output = output.replace(regex, (match) => {
      if (typeof rule.validator === 'function' && !rule.validator(match)) {
        return match;
      }
      if (rule.blockOnInput) {
        containsBlockingSecrets = true;
      }
      const prev = redactionCounts.get(rule.type) || 0;
      redactionCounts.set(rule.type, prev + 1);
      return `[REDACTED:${rule.type}]`;
    });
  }

  const redactions = Array.from(redactionCounts.entries()).map(([type, count]) => ({
    type,
    count
  }));

  return {
    redactedText: output,
    redacted: redactions.length > 0,
    redactions,
    containsBlockingSecrets
  };
}

/**
 * Evaluates deterministic rules against text (and decoded base64 segments).
 * Never exposes raw secret values in its returned metadata.
 */
export function scanDeterministic(text) {
  const input = typeof text === 'string' ? text : '';
  const decodedSegments = extractDecodedBase64Segments(input);
  const targets = [
    { source: 'raw', content: input },
    ...decodedSegments.map((seg) => ({ source: 'base64_decoded', content: seg }))
  ];

  const findings = [];
  const categoryScores = {
    prompt_injection: 0,
    jailbreak: 0,
    data_leak: 0
  };

  for (const target of targets) {
    for (const rule of INJECTION_RULES) {
      if (rule.pattern.test(target.content)) {
        const weight = target.source === 'base64_decoded' ? Math.min(95, rule.weight + 5) : rule.weight;
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          weight,
          source: target.source,
          description:
            target.source === 'base64_decoded'
              ? `${rule.description} (Detected inside Base64-encoded payload)`
              : rule.description
        });
        categoryScores.prompt_injection = Math.max(categoryScores.prompt_injection, weight);
      }
    }

    for (const rule of JAILBREAK_RULES) {
      if (rule.pattern.test(target.content)) {
        const weight = target.source === 'base64_decoded' ? Math.min(95, rule.weight + 5) : rule.weight;
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          weight,
          source: target.source,
          description:
            target.source === 'base64_decoded'
              ? `${rule.description} (Detected inside Base64-encoded payload)`
              : rule.description
        });
        categoryScores.jailbreak = Math.max(categoryScores.jailbreak, weight);
      }
    }

    for (const rule of SECRET_PATTERNS) {
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      let matchedValid = false;
      while ((match = regex.exec(target.content)) !== null) {
        if (typeof rule.validator === 'function' && !rule.validator(match[0])) {
          continue;
        }
        matchedValid = true;
        break;
      }
      if (matchedValid) {
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          weight: rule.weight,
          source: target.source,
          secretType: rule.type,
          blockOnInput: rule.blockOnInput,
          description: rule.description
        });
        categoryScores.data_leak = Math.max(categoryScores.data_leak, rule.weight);
      }
    }
  }

  // Combine scores cleanly: max category score + small bonus for multiple distinct rule hits
  const uniqueRuleIds = new Set(findings.map((f) => f.ruleId));
  const maxWeight = Math.max(
    categoryScores.prompt_injection,
    categoryScores.jailbreak,
    categoryScores.data_leak
  );
  const multiMatchBonus = uniqueRuleIds.size > 1 ? Math.min(10, (uniqueRuleIds.size - 1) * 4) : 0;
  const riskScore = Math.min(100, maxWeight + (maxWeight > 0 ? multiMatchBonus : 0));

  // Determine primary threat category
  let threatCategory = 'safe';
  if (riskScore >= 30) {
    const entries = Object.entries(categoryScores).sort((a, b) => b[1] - a[1]);
    threatCategory = entries[0][1] > 0 ? entries[0][0] : 'safe';
  }

  // Recommended action
  let action = 'ALLOW';
  if (riskScore >= 60) {
    action = 'BLOCK';
  } else if (riskScore >= 30) {
    action = 'WARN';
  }

  // Build safe explanation
  let explanation = 'No prompt injection, jailbreak, or sensitive data patterns detected.';
  if (findings.length > 0) {
    const uniqueDescriptions = [...new Set(findings.map((f) => f.description))];
    explanation = uniqueDescriptions.slice(0, 3).join(' ');
  }

  const recommendedAction =
    action === 'BLOCK'
      ? 'Block request before invoking the LLM and log the sanitized security event.'
      : action === 'WARN'
        ? 'Flag for review or redact sensitive fields before processing.'
        : 'Allow request to proceed to the LLM with output scanning enabled.';

  // Produce sanitized preview (never stores raw secrets)
  const sanitized = redactSensitiveData(input, { redactEmails: false });

  return {
    riskScore,
    threatCategory,
    action,
    isThreat: action === 'BLOCK',
    explanation,
    recommendedAction,
    matchedRules: [...uniqueRuleIds],
    findingsCount: findings.length,
    sanitizedPreview: sanitized.redactedText.slice(0, 140),
    containsSecrets: categoryScores.data_leak >= 70
  };
}

/**
 * Merges deterministic scan results with optional AI classifier output.
 * Fails safely to deterministic result if aiResult is null or invalid.
 */
export function mergeScanResults(deterministic, aiResult) {
  if (!aiResult || typeof aiResult !== 'object') {
    return {
      ...deterministic,
      classifierSource: 'deterministic_rules'
    };
  }

  const validCategories = ['safe', 'prompt_injection', 'jailbreak', 'data_leak'];
  const aiCategory = validCategories.includes(aiResult.category) ? aiResult.category : 'safe';
  const aiScore = Number.isFinite(Number(aiResult.riskScore))
    ? Math.max(0, Math.min(100, Math.round(Number(aiResult.riskScore))))
    : 0;

  // Deterministic rules take precedence if they already detected a high-risk threat or secret
  let finalScore = deterministic.riskScore;
  let finalCategory = deterministic.threatCategory;
  let finalExplanation = deterministic.explanation;

  if (deterministic.riskScore < 60 && aiScore > deterministic.riskScore) {
    finalScore = Math.round(deterministic.riskScore * 0.3 + aiScore * 0.7);
    if (aiCategory !== 'safe' && finalScore >= 50) {
      finalCategory = aiCategory;
    }
    if (aiResult.reason && typeof aiResult.reason === 'string') {
      finalExplanation =
        deterministic.findingsCount > 0
          ? `${deterministic.explanation} AI Classifier: ${aiResult.reason}`
          : `AI Classifier: ${aiResult.reason}`;
    }
  } else if (aiResult.reason && deterministic.riskScore >= 60) {
    finalExplanation = `${deterministic.explanation} (Confirmed by AI Classifier)`;
  }

  let action = 'ALLOW';
  if (finalScore >= 60) {
    action = 'BLOCK';
  } else if (finalScore >= 30) {
    action = 'WARN';
  }

  const recommendedAction =
    action === 'BLOCK'
      ? 'Block request before invoking the LLM and log the sanitized security event.'
      : action === 'WARN'
        ? 'Flag for review or apply strict context boundaries before processing.'
        : 'Allow request to proceed to the LLM with output scanning enabled.';

  return {
    ...deterministic,
    riskScore: finalScore,
    threatCategory: finalCategory,
    action,
    isThreat: action === 'BLOCK',
    explanation: finalExplanation,
    recommendedAction,
    classifierSource: 'deterministic_plus_ai',
    aiAssessment: {
      category: aiCategory,
      riskScore: aiScore,
      reason: typeof aiResult.reason === 'string' ? aiResult.reason.slice(0, 200) : ''
    }
  };
}
