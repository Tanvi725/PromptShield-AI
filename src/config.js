import dotenv from 'dotenv';

dotenv.config();

const rawKey = (process.env.GEMINI_API_KEY || '').trim();
const isPlaceholderKey =
  !rawKey ||
  rawKey === 'your_gemini_api_key_here' ||
  rawKey.startsWith('REPLACE_') ||
  rawKey.length < 15;

export const config = {
  port: Number.parseInt(process.env.PORT || '3000', 10) || 3000,
  geminiApiKey: isPlaceholderKey ? '' : rawKey,
  geminiModel: (process.env.GEMINI_MODEL || 'gemini-3.5-flash').trim(),
  maxPromptLength: Number.parseInt(process.env.MAX_PROMPT_LENGTH || '4000', 10) || 4000,
  maxBodySize: '32kb',
  rateLimitWindowMs: Number.parseInt(process.env.RATE_LIMIT_WINDOW_MS || '60000', 10) || 60000,
  rateLimitMaxRequests: Number.parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '60', 10) || 60,
  enableAiClassifier: (process.env.ENABLE_AI_CLASSIFIER || 'true').toLowerCase() !== 'false',
  isDemoMode: isPlaceholderKey
};
