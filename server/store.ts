import crypto from 'node:crypto';

export interface StoredSecret {
  id: string;
  ciphertext: string;
  iv: string;
  salt?: string;
  hasPassphrase: boolean;
  filename?: string;
  maxViews: number;
  viewsLeft: number;
  createdAt: number;
  expiresAt: number;
}

export interface CreateSecretInput {
  ciphertext: string;
  iv: string;
  salt?: string;
  hasPassphrase?: boolean;
  filename?: string;
  ttlSeconds: number;
  maxViews: number;
}

export interface SecretMeta {
  id: string;
  hasPassphrase: boolean;
  filename?: string;
  viewsLeft: number;
  maxViews: number;
  expiresAt: number;
}

export const MIN_TTL_SECONDS = 60; // 1 minute
export const MAX_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
export const MIN_VIEWS = 1;
export const MAX_VIEWS = 10;

export class SecretStore {
  private readonly items = new Map<string, StoredSecret>();
  private readonly cleanupTimer?: NodeJS.Timeout;

  constructor(cleanupIntervalMs = 60_000) {
    if (cleanupIntervalMs > 0) {
      this.cleanupTimer = setInterval(() => this.purgeExpired(), cleanupIntervalMs);
      this.cleanupTimer.unref();
    }
  }

  create(input: CreateSecretInput, now = Date.now()): StoredSecret {
    const ttl = Math.min(Math.max(Math.floor(input.ttlSeconds), MIN_TTL_SECONDS), MAX_TTL_SECONDS);
    const maxViews = Math.min(Math.max(Math.floor(input.maxViews), MIN_VIEWS), MAX_VIEWS);
    const id = crypto.randomBytes(12).toString('base64url');

    const record: StoredSecret = {
      id,
      ciphertext: input.ciphertext,
      iv: input.iv,
      salt: input.salt,
      hasPassphrase: Boolean(input.hasPassphrase),
      filename: input.filename?.slice(0, 120),
      maxViews,
      viewsLeft: maxViews,
      createdAt: now,
      expiresAt: now + ttl * 1000,
    };

    this.items.set(id, record);
    return record;
  }

  getMeta(id: string, now = Date.now()): SecretMeta | null {
    const item = this.items.get(id);
    if (!item) return null;
    if (now >= item.expiresAt) {
      this.items.delete(id);
      return null;
    }

    return {
      id: item.id,
      hasPassphrase: item.hasPassphrase,
      filename: item.filename,
      viewsLeft: item.viewsLeft,
      maxViews: item.maxViews,
      expiresAt: item.expiresAt,
    };
  }

  consume(id: string, now = Date.now()): { secret: StoredSecret; burned: boolean } | null {
    const item = this.items.get(id);
    if (!item) return null;
    if (now >= item.expiresAt) {
      this.items.delete(id);
      return null;
    }

    item.viewsLeft -= 1;
    const burned = item.viewsLeft <= 0;
    if (burned) {
      this.items.delete(id);
    }

    return { secret: { ...item }, burned };
  }

  burn(id: string): boolean {
    return this.items.delete(id);
  }

  purgeExpired(now = Date.now()): number {
    let removed = 0;
    for (const [id, item] of this.items.entries()) {
      if (now >= item.expiresAt) {
        this.items.delete(id);
        removed += 1;
      }
    }
    return removed;
  }

  size(): number {
    return this.items.size;
  }

  close(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
    }
  }
}
