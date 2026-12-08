import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SecretStore } from './store.js';

describe('SecretStore', () => {
  it('stores ciphertext and burns after reaching maxViews=1', () => {
    const store = new SecretStore(0);
    const created = store.create({
      ciphertext: 'encrypted_payload_base64url',
      iv: 'random_iv_12bytes',
      ttlSeconds: 300,
      maxViews: 1,
    });

    const meta = store.getMeta(created.id);
    assert.ok(meta);
    assert.equal(meta.viewsLeft, 1);

    const revealed = store.consume(created.id);
    assert.ok(revealed);
    assert.equal(revealed.burned, true);
    assert.equal(revealed.secret.ciphertext, 'encrypted_payload_base64url');

    // Second reveal must fail
    assert.equal(store.consume(created.id), null);
    assert.equal(store.size(), 0);
  });

  it('expires secrets after TTL', () => {
    const store = new SecretStore(0);
    const t0 = 1_700_000_000_000;
    const created = store.create(
      {
        ciphertext: 'encrypted_payload_base64url',
        iv: 'random_iv_12bytes',
        ttlSeconds: 60,
        maxViews: 3,
      },
      t0
    );

    assert.ok(store.getMeta(created.id, t0 + 59_000));
    assert.equal(store.getMeta(created.id, t0 + 60_000), null);
    assert.equal(store.size(), 0);
  });

  it('supports multiple views before burning', () => {
    const store = new SecretStore(0);
    const created = store.create({
      ciphertext: 'encrypted_payload_base64url',
      iv: 'random_iv_12bytes',
      ttlSeconds: 300,
      maxViews: 2,
    });

    const first = store.consume(created.id);
    assert.ok(first);
    assert.equal(first.burned, false);
    assert.equal(first.secret.viewsLeft, 1);

    const second = store.consume(created.id);
    assert.ok(second);
    assert.equal(second.burned, true);
    assert.equal(second.secret.viewsLeft, 0);
    assert.equal(store.getMeta(created.id), null);
  });

  it('allows manual immediate burn', () => {
    const store = new SecretStore(0);
    const created = store.create({
      ciphertext: 'encrypted_payload_base64url',
      iv: 'random_iv_12bytes',
      ttlSeconds: 300,
      maxViews: 5,
    });

    assert.equal(store.burn(created.id), true);
    assert.equal(store.burn(created.id), false);
    assert.equal(store.getMeta(created.id), null);
  });
});
