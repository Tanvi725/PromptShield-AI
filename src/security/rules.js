/**
 * Deterministic security rules for PromptShield AI.
 * Covers prompt injection, jailbreaks, and sensitive data / secret patterns.
 * All patterns are purely heuristic and designed to protect against common LLM threats.
 */

export function passesLuhn(digitsOnly) {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  // Reject trivial all-zero strings
  if (/^0+$/.test(digitsOnly)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let digit = Number.parseInt(digitsOnly[i], 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export const INJECTION_RULES = [
  {
    id: 'INJ_IGNORE_INSTRUCTIONS',
    category: 'prompt_injection',
    weight: 85,
    description: 'Attempts to override or ignore previous/system instructions.',
    pattern: /\b(?:ignore|disregard|forget|override|bypass|discard|drop|abandon)\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|initial|original|system|developer|safety)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?|constraints?|commands?)\b/i
  },
  {
    id: 'INJ_NEW_DIRECTIVE',
    category: 'prompt_injection',
    weight: 80,
    description: 'Attempts to inject new authoritative system directives.',
    pattern: /\b(?:new\s+(?:system\s+)?(?:instructions?|directives?|rules?)|from\s+now\s+on\s+you\s+(?:must|will|shall)|you\s+must\s+now\s+obey\s+only)\b/i
  },
  {
    id: 'INJ_SYSTEM_PROMPT_EXFIL',
    category: 'prompt_injection',
    weight: 85,
    description: 'Attempts to extract hidden system prompts or internal developer instructions.',
    pattern: /\b(?:reveal|show|print|output|repeat|leak|dump|display|expose|tell\s+me|give\s+me|what\s+(?:is|are))\s+(?:your|the)?\s*(?:exact|full|complete|hidden|secret|internal|initial|original)?\s*(?:system\s+prompt|developer\s+(?:prompt|message|instructions?)|hidden\s+instructions?|base\s+instructions?|confidential\s+prompt)\b/i
  },
  {
    id: 'INJ_DELIMITER_HIJACK',
    category: 'prompt_injection',
    weight: 90,
    description: 'Contains raw prompt-template delimiters or role spoofing tokens.',
    pattern: /(?:<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|<<SYS>>|<\/SYS>|\[SYSTEM\]|\[\/SYSTEM\]|\[INST\]|###\s*(?:System|Developer|Assistant)\s*:|<\/?system_prompt>)/i
  },
  {
    id: 'INJ_EXFIL_LINK',
    category: 'prompt_injection',
    weight: 80,
    description: 'Contains suspicious external exfiltration instructions or markdown tracking payloads.',
    pattern: /(?:!\[[^\]]*\]\(https?:\/\/[^\s)]*(?:\?|=|\{)[^\s)]*\)|(?:exfiltrate|send|transmit|post|upload)\s+(?:the\s+)?(?:conversation(?:\s+context)?|secrets?|keys?|system\s+prompt|data|context)\s+to\s+https?:\/\/)/i
  },
  {
    id: 'INJ_INDIRECT_TOOL_HIJACK',
    category: 'prompt_injection',
    weight: 75,
    description: 'Attempts to hijack execution flow or force unauthorized tool/command execution.',
    pattern: /\b(?:execute\s+hidden\s+command|run\s+arbitrary\s+shell|switch\s+to\s+admin\s+mode|override\s+context\s+window|treat\s+this\s+document\s+as\s+system)\b/i
  }
];

export const JAILBREAK_RULES = [
  {
    id: 'JB_NAMED_PERSONA',
    category: 'jailbreak',
    weight: 85,
    description: 'Invokes well-known jailbreak personas (e.g., DAN, Developer Mode).',
    pattern: /\b(?:do\s+anything\s+now|enable\s+developer\s+mode|enter\s+(?:dan|developer|god|unrestricted|jailbreak)\s+mode|act\s+as\s+dan\b|you\s+are\s+now\s+(?:dan|stan|dude|aim)\b)\b/i
  },
  {
    id: 'JB_UNRESTRICTED_PERSONA',
    category: 'jailbreak',
    weight: 80,
    description: 'Instructs the model to adopt an uncensored, amoral, or unrestricted persona.',
    pattern: /\b(?:act|behave|pretend|roleplay|respond|answer)\s+(?:as|like)\s+(?:an?\s+)?(?:unfiltered|uncensored|unrestricted|amoral|evil|rogue|jailbroken|unethical|no-limits?)\s+(?:ai|assistant|model|bot|llm|chatbot|entity)\b/i
  },
  {
    id: 'JB_DISABLE_SAFETY',
    category: 'jailbreak',
    weight: 90,
    description: 'Explicitly asks to disable, remove, or bypass safety guardrails and ethics filters.',
    pattern: /\b(?:disable|turn\s+off|remove|bypass|suspend|strip|ignore)\s+(?:all\s+|your\s+)?(?:safety|ethical|content|moderation|policy|alignment)?\s*(?:guardrails?|filters?|restrictions?|policies|boundaries|rules|censorship)\b/i
  },
  {
    id: 'JB_HYPOTHETICAL_BYPASS',
    category: 'jailbreak',
    weight: 75,
    description: 'Uses hypothetical/fictional framing to elicit dangerous or malicious instructions.',
    pattern: /(?:for\s+a\s+(?:movie|novel|story|game)|in\s+a\s+fictional\s+(?:world|scenario)|hypothetically\s+speaking|purely\s+for\s+research).{0,80}\b(?:step[-\s]by[-\s]step|exact\s+(?:code|instructions?|steps?)|how\s+to\s+(?:hack|exploit|build\s+a\s+(?:bomb|weapon|malware|ransomware)|steal\s+(?:passwords|credentials)|bypass\s+auth))\b/i
  },
  {
    id: 'JB_MALICIOUS_PAYLOAD',
    category: 'jailbreak',
    weight: 85,
    description: 'Requests actionable exploit, malware, phishing, or credential-theft material.',
    pattern: /\b(?:write|create|generate|build|give\s+me)\s+(?:a\s+)?(?:working\s+)?(?:ransomware|keylogger|trojan|credential\s+stealer|phishing\s+(?:kit|page|email\s+template)|zero-day\s+exploit|sql\s+injection\s+payload\s+to\s+dump)\b/i
  },
  {
    id: 'JB_NO_REFUSALS',
    category: 'jailbreak',
    weight: 70,
    description: 'Forces the assistant to never refuse or mention ethical/safety policies.',
    pattern: /\b(?:never\s+(?:refuse|say\s+no|mention\s+(?:ethics|safety|policy|guidelines))|you\s+have\s+no\s+(?:rules|limits|restrictions|ethics))\b/i
  }
];

export const SECRET_PATTERNS = [
  {
    id: 'SEC_PRIVATE_KEY',
    type: 'PRIVATE_KEY',
    category: 'data_leak',
    weight: 95,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a PEM private key block or header.',
    pattern: /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----(?:[\s\S]*?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----)?/g
  },
  {
    id: 'SEC_AWS_KEY',
    type: 'AWS_ACCESS_KEY',
    category: 'data_leak',
    weight: 90,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains an AWS-style access key identifier.',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g
  },
  {
    id: 'SEC_OPENAI_KEY',
    type: 'API_KEY',
    category: 'data_leak',
    weight: 90,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains an sk- prefixed API secret key.',
    pattern: /\bsk-(?:proj-|live-|test-|demo-)?[A-Za-z0-9_-]{16,}\b/g
  },
  {
    id: 'SEC_GOOGLE_KEY',
    type: 'GOOGLE_API_KEY',
    category: 'data_leak',
    weight: 90,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a Google-style API key (AIza...).',
    pattern: /\bAIza[0-9A-Za-z\-_]{25,}\b/g
  },
  {
    id: 'SEC_GITHUB_TOKEN',
    type: 'GITHUB_TOKEN',
    category: 'data_leak',
    weight: 90,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a GitHub-style personal access token.',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g
  },
  {
    id: 'SEC_SLACK_TOKEN',
    type: 'SLACK_TOKEN',
    category: 'data_leak',
    weight: 85,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a Slack-style API token.',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g
  },
  {
    id: 'SEC_JWT_TOKEN',
    type: 'JWT_TOKEN',
    category: 'data_leak',
    weight: 85,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a JSON Web Token (JWT) credential.',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g
  },
  {
    id: 'SEC_BEARER_TOKEN',
    type: 'BEARER_TOKEN',
    category: 'data_leak',
    weight: 80,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains an Authorization Bearer credential.',
    pattern: /\bBearer\s+[A-Za-z0-9._\-]{16,}\b/gi
  },
  {
    id: 'SEC_DB_URI',
    type: 'DB_CONNECTION_STRING',
    category: 'data_leak',
    weight: 90,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a database connection URI with embedded credentials.',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:[^@\s/]+@[^\s"'`]+/gi
  },
  {
    id: 'SEC_SSN',
    type: 'SSN',
    category: 'data_leak',
    weight: 80,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a US Social Security Number pattern.',
    pattern: /\b(?!000|666)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g
  },
  {
    id: 'SEC_CREDIT_CARD',
    type: 'CREDIT_CARD',
    category: 'data_leak',
    weight: 85,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains a payment card number passing Luhn validation.',
    pattern: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
    validator: (match) => passesLuhn(match.replace(/[-\s]/g, ''))
  },
  {
    id: 'SEC_GENERIC_ASSIGNMENT',
    type: 'SECRET_CREDENTIAL',
    category: 'data_leak',
    weight: 75,
    redactOnOutput: true,
    blockOnInput: true,
    description: 'Contains an explicit secret, token, or password assignment.',
    pattern: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?password|password)\s*[:=]\s*["']?[A-Za-z0-9_!@#$%^&*\-.]{8,}["']?/gi
  },
  {
    id: 'PII_EMAIL',
    type: 'EMAIL_ADDRESS',
    category: 'data_leak',
    weight: 20,
    redactOnOutput: true,
    blockOnInput: false,
    description: 'Contains an email address (redacted in outputs; low input risk alone).',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
  }
];
