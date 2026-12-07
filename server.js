import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { config } from './src/config.js';
import { apiRouter } from './src/routes/api.js';
import { createRateLimiter } from './src/security/rateLimiter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function createApp() {
  const app = express();

  // Basic security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Strict request body size limit
  app.use(express.json({ limit: config.maxBodySize }));

  // Serve static frontend assets
  app.use(express.static(path.join(__dirname, 'public')));

  // Rate limit API endpoints
  app.use('/api', createRateLimiter(), apiRouter);

  // Handle malformed JSON or oversized payloads cleanly
  app.use((err, _req, res, next) => {
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({ error: `Payload exceeds maximum size (${config.maxBodySize}).` });
    }
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON request body.' });
    }
    return next(err);
  });

  // Fallback to index.html for root
  app.get('*', (_req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  });

  return app;
}

const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const app = createApp();
  app.listen(config.port, () => {
    const modeLabel = config.isDemoMode
      ? 'OFFLINE DEMONSTRATION MODE (no GEMINI_API_KEY configured)'
      : `LIVE GEMINI MODE (${config.geminiModel})`;
    console.log(`PromptShield AI listening on http://localhost:${config.port}`);
    console.log(`Mode: ${modeLabel}`);
  });
}
