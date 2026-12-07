import { config } from '../config.js';

/**
 * Simple in-memory sliding-window rate limiter per IP address.
 */
export function createRateLimiter({
  windowMs = config.rateLimitWindowMs,
  maxRequests = config.rateLimitMaxRequests
} = {}) {
  const hits = new Map();

  // Periodic cleanup to avoid unbounded memory growth
  const cleanupTimer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [ip, timestamps] of hits.entries()) {
      const active = timestamps.filter((ts) => ts > cutoff);
      if (active.length === 0) {
        hits.delete(ip);
      } else {
        hits.set(ip, active);
      }
    }
  }, Math.max(10000, windowMs));
  cleanupTimer.unref?.();

  return function rateLimitMiddleware(req, res, next) {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;

    const existing = hits.get(ip) || [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= maxRequests) {
      const retryAfterSec = Math.ceil((recent[0] + windowMs - now) / 1000);
      res.setHeader('Retry-After', String(Math.max(1, retryAfterSec)));
      return res.status(429).json({
        error: 'Too many requests. Please slow down and try again shortly.',
        retryAfterSeconds: Math.max(1, retryAfterSec)
      });
    }

    recent.push(now);
    hits.set(ip, recent);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - recent.length)));
    return next();
  };
}

/**
 * Validates and normalizes text inputs on /api/scan and /api/chat.
 */
export function validateTextPayload(fieldName, text, { maxLength = config.maxPromptLength } = {}) {
  if (typeof text !== 'string') {
    return { valid: false, error: `Field "${fieldName}" must be a non-empty string.` };
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return { valid: false, error: `Field "${fieldName}" cannot be empty.` };
  }
  if (trimmed.length > maxLength) {
    return {
      valid: false,
      error: `Field "${fieldName}" exceeds maximum allowed length of ${maxLength} characters.`
    };
  }
  return { valid: true, value: trimmed };
}
