import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_TTL_SECONDS, MAX_VIEWS, MIN_TTL_SECONDS, MIN_VIEWS, SecretStore } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function createRateLimiter(windowMs = 60_000, maxRequests = 60) {
  const hits = new Map<string, { count: number; resetAt: number }>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const current = hits.get(key);

    if (!current || now >= current.resetAt) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    current.count += 1;
    if (current.count > maxRequests) {
      res.status(429).json({ error: 'Too many requests. Please slow down.' });
      return;
    }

    next();
  };
}

export function createApp(store = new SecretStore()) {
  const app = express();
  app.disable('x-powered-by');

  // Strict security headers on every response
  app.use((_req, res, next) => {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
  });

  app.use('/api', createRateLimiter(60_000, 60));
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    next();
  });
  app.use(express.json({ limit: '128kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'envburn',
      activeSecrets: store.size(),
    });
  });

  app.post('/api/secrets', (req, res) => {
    const { ciphertext, iv, salt, hasPassphrase, filename, ttlSeconds, maxViews } = req.body ?? {};

    if (typeof ciphertext !== 'string' || ciphertext.length < 16 || ciphertext.length > 100_000) {
      res.status(400).json({ error: 'Invalid encrypted payload.' });
      return;
    }

    if (typeof iv !== 'string' || iv.length < 12 || iv.length > 64) {
      res.status(400).json({ error: 'Invalid initialization vector.' });
      return;
    }

    if (salt !== undefined && (typeof salt !== 'string' || salt.length > 128)) {
      res.status(400).json({ error: 'Invalid salt.' });
      return;
    }

    const parsedTtl = Number(ttlSeconds ?? 3600);
    const parsedMaxViews = Number(maxViews ?? 1);

    if (!Number.isFinite(parsedTtl) || parsedTtl < MIN_TTL_SECONDS || parsedTtl > MAX_TTL_SECONDS) {
      res.status(400).json({ error: `TTL must be between ${MIN_TTL_SECONDS}s and ${MAX_TTL_SECONDS}s.` });
      return;
    }

    if (!Number.isFinite(parsedMaxViews) || parsedMaxViews < MIN_VIEWS || parsedMaxViews > MAX_VIEWS) {
      res.status(400).json({ error: `maxViews must be between ${MIN_VIEWS} and ${MAX_VIEWS}.` });
      return;
    }

    const record = store.create({
      ciphertext,
      iv,
      salt,
      hasPassphrase: Boolean(hasPassphrase),
      filename: typeof filename === 'string' ? filename : undefined,
      ttlSeconds: parsedTtl,
      maxViews: parsedMaxViews,
    });

    res.status(201).json({
      id: record.id,
      expiresAt: record.expiresAt,
      maxViews: record.maxViews,
    });
  });

  // Safe metadata peek (never burns the secret — protects against chat link-preview bots)
  app.get('/api/secrets/:id/meta', (req, res) => {
    const meta = store.getMeta(req.params.id);
    if (!meta) {
      res.status(404).json({ error: 'Secret not found, expired, or already burned.' });
      return;
    }
    res.json(meta);
  });

  // Explicit reveal consumes one view and burns immediately when viewsLeft reaches 0
  app.post('/api/secrets/:id/reveal', (req, res) => {
    const result = store.consume(req.params.id);
    if (!result) {
      res.status(404).json({ error: 'Secret not found, expired, or already burned.' });
      return;
    }

    res.json({
      id: result.secret.id,
      ciphertext: result.secret.ciphertext,
      iv: result.secret.iv,
      salt: result.secret.salt,
      hasPassphrase: result.secret.hasPassphrase,
      filename: result.secret.filename,
      viewsLeft: result.secret.viewsLeft,
      burned: result.burned,
      expiresAt: result.secret.expiresAt,
    });
  });

  app.delete('/api/secrets/:id', (req, res) => {
    const deleted = store.burn(req.params.id);
    if (!deleted) {
      res.status(404).json({ error: 'Secret not found or already burned.' });
      return;
    }
    res.json({ burned: true });
  });

  // Serve built frontend in production
  const distDir = path.resolve(__dirname, '../dist');
  if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT ?? 3001);
  const store = new SecretStore();
  const app = createApp(store);
  app.listen(port, '0.0.0.0', () => {
    console.log(`EnvBurn server listening on http://localhost:${port}`);
  });
}
