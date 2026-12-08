/**
 * Zero-Knowledge Client-Side Cryptography (Web Crypto API)
 *
 * - Generates a fresh 256-bit key in the browser.
 * - Encrypts plaintext with AES-256-GCM + random 96-bit IV.
 * - Optional passphrase strengthens the key via PBKDF2-SHA256 (210,000 iterations)
 *   combined with the URL fragment key using HKDF-SHA256.
 * - The fragment key (#k=...) is NEVER sent to the server by the browser.
 */

const PBKDF2_ITERATIONS = 210_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(rawKeyBytes: Uint8Array, passphrase?: string, salt?: Uint8Array): Promise<CryptoKey> {
  if (!passphrase) {
    return crypto.subtle.importKey('raw', rawKeyBytes as BufferSource, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  const effectiveSalt = salt ?? crypto.getRandomValues(new Uint8Array(16));
  const passMaterial = await crypto.subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  const passBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: effectiveSalt as BufferSource,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      passMaterial,
      256
    )
  );

  // Combine URL key + PBKDF2 output via HKDF
  const combined = new Uint8Array(rawKeyBytes.length + passBits.length);
  combined.set(rawKeyBytes, 0);
  combined.set(passBits, rawKeyBytes.length);

  const hkdfKey = await crypto.subtle.importKey('raw', combined as BufferSource, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: effectiveSalt as BufferSource,
      info: encoder.encode('envburn-v1-aes-gcm'),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export interface EncryptedBundle {
  ciphertext: string;
  iv: string;
  salt?: string;
  fragmentKey: string;
  hasPassphrase: boolean;
}

export async function encryptSecret(plaintext: string, passphrase?: string): Promise<EncryptedBundle> {
  const rawKeyBytes = crypto.getRandomValues(new Uint8Array(32));
  const ivBytes = crypto.getRandomValues(new Uint8Array(12));
  const cleanPass = passphrase?.trim() || undefined;
  const saltBytes = cleanPass ? crypto.getRandomValues(new Uint8Array(16)) : undefined;

  const aesKey = await deriveAesKey(rawKeyBytes, cleanPass, saltBytes);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: ivBytes as BufferSource },
    aesKey,
    encoder.encode(plaintext)
  );

  return {
    ciphertext: toBase64Url(new Uint8Array(encrypted)),
    iv: toBase64Url(ivBytes),
    salt: saltBytes ? toBase64Url(saltBytes) : undefined,
    fragmentKey: toBase64Url(rawKeyBytes),
    hasPassphrase: Boolean(cleanPass),
  };
}

export async function decryptSecret(params: {
  ciphertext: string;
  iv: string;
  fragmentKey: string;
  passphrase?: string;
  salt?: string;
}): Promise<string> {
  const rawKeyBytes = fromBase64Url(params.fragmentKey);
  const ivBytes = fromBase64Url(params.iv);
  const cipherBytes = fromBase64Url(params.ciphertext);
  const saltBytes = params.salt ? fromBase64Url(params.salt) : undefined;

  const aesKey = await deriveAesKey(rawKeyBytes, params.passphrase?.trim() || undefined, saltBytes);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBytes as BufferSource },
    aesKey,
    cipherBytes as BufferSource
  );

  return decoder.decode(decrypted);
}
