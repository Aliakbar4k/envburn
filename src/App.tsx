import { type ChangeEvent, type DragEvent, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Eye,
  Flame,
  KeyRound,
  Lock,
  Plus,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { decryptSecret, encryptSecret } from './lib/crypto';

interface SecretMeta {
  id: string;
  hasPassphrase: boolean;
  filename?: string;
  viewsLeft: number;
  maxViews: number;
  expiresAt: number;
}

const TTL_OPTIONS = [
  { label: '10 minutes', seconds: 600 },
  { label: '1 hour', seconds: 3600 },
  { label: '24 hours', seconds: 86400 },
  { label: '7 days', seconds: 604800 },
];

const VIEW_OPTIONS = [
  { label: '1 view (Burn after reading)', value: 1 },
  { label: '3 views', value: 3 },
  { label: '5 views', value: 5 },
];

function parseSecretRoute(): { id: string; key: string } | null {
  const match = window.location.pathname.match(/^\/s\/([A-Za-z0-9_-]+)$/);
  if (!match) return null;
  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const key = hashParams.get('k') || '';
  return { id: match[1], key };
}

function formatExpiry(ts: number): string {
  const diffMin = Math.max(1, Math.round((ts - Date.now()) / 60_000));
  if (diffMin < 60) return `in ${diffMin} min`;
  const hours = Math.round(diffMin / 60);
  if (hours < 48) return `in ${hours}h`;
  return `in ${Math.round(hours / 24)}d`;
}

export default function App() {
  const route = useMemo(() => parseSecretRoute(), []);

  return (
    <div className="app-shell">
      <header className="header">
        <a className="brand" href="/">
          <div className="brand-icon">
            <Flame size={22} />
          </div>
          <div>
            <h1>EnvBurn</h1>
            <p>Zero-knowledge .env &amp; secret sharing</p>
          </div>
        </a>
        <div className="badge">
          <ShieldCheck size={15} />
          AES-256-GCM Client-Side
        </div>
      </header>

      {route ? <RevealView secretId={route.id} fragmentKey={route.key} /> : <CreateView />}

      <footer className="footer">
        Encryption &amp; decryption happen <strong>100% in your browser</strong> via Web Crypto API.
        <br />
        The decryption key stays in the URL <code>#fragment</code> and is never transmitted to the server.
      </footer>
    </div>
  );
}

function CreateView() {
  const [secretText, setSecretText] = useState('');
  const [filename, setFilename] = useState<string | undefined>(undefined);
  const [ttlSeconds, setTtlSeconds] = useState(3600);
  const [maxViews, setMaxViews] = useState(1);
  const [passphrase, setPassphrase] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdLink, setCreatedLink] = useState<string | null>(null);
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [burned, setBurned] = useState(false);

  const loadFile = async (file: File) => {
    if (file.size > 64 * 1024) {
      setError('File is too large. Keep secrets under 64 KB.');
      return;
    }
    const content = await file.text();
    setSecretText(content);
    setFilename(file.name);
    setError(null);
  };

  const handleFileInput = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) void loadFile(file);
  };

  const handleDrop = (e: DragEvent<HTMLTextAreaElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) void loadFile(file);
  };

  const handleCreate = async () => {
    if (!secretText.trim()) {
      setError('Paste a secret or drop a .env file first.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const bundle = await encryptSecret(secretText, passphrase);
      const res = await fetch('/api/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ciphertext: bundle.ciphertext,
          iv: bundle.iv,
          salt: bundle.salt,
          hasPassphrase: bundle.hasPassphrase,
          filename,
          ttlSeconds,
          maxViews,
        }),
      });

      const data = (await res.json()) as { id?: string; error?: string };
      if (!res.ok || !data.id) {
        throw new Error(data.error || 'Failed to store encrypted secret.');
      }

      const shareUrl = `${window.location.origin}/s/${data.id}#k=${bundle.fragmentKey}`;
      setCreatedLink(shareUrl);
      setCreatedId(data.id);
      setSecretText('');
      setPassphrase('');
      setBurned(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encryption failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = async () => {
    if (!createdLink) return;
    await navigator.clipboard.writeText(createdLink);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleBurnNow = async () => {
    if (!createdId) return;
    await fetch(`/api/secrets/${createdId}`, { method: 'DELETE' });
    setBurned(true);
  };

  if (createdLink) {
    return (
      <main className="card">
        <h2 className="section-title">Encrypted link ready</h2>
        <p className="section-sub">
          Share this one-time URL with your teammate. The decryption key is embedded only in the URL hash.
        </p>

        <div className="link-box">
          <input type="text" readOnly value={createdLink} onFocus={(e) => e.currentTarget.select()} />
          <button type="button" className="btn btn-secondary" onClick={handleCopy}>
            {copied ? <Check size={16} /> : <Copy size={16} />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>

        {burned ? (
          <div className="alert alert-error">
            <Flame size={18} />
            <span>This secret has been permanently burned from the server.</span>
          </div>
        ) : (
          <div className="alert alert-ok">
            <Lock size={18} />
            <span>
              Encrypted locally with AES-256-GCM. The server only holds ciphertext and cannot read your data.
            </span>
          </div>
        )}

        <div className="actions-row">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              setCreatedLink(null);
              setCreatedId(null);
              setFilename(undefined);
            }}
          >
            <Plus size={16} />
            Create another secret
          </button>
          {!burned && (
            <button type="button" className="btn btn-danger" onClick={handleBurnNow}>
              <Flame size={16} />
              Burn now
            </button>
          )}
        </div>
      </main>
    );
  }

  return (
    <main className="card">
      <h2 className="section-title">Share a secret or .env file safely</h2>
      <p className="section-sub">
        Stop pasting API keys and database URLs into Slack or Telegram. Encrypt locally and burn after reading.
      </p>

      <div className="textarea-wrap">
        <textarea
          placeholder={'DATABASE_URL=postgres://user:pass@host:5432/db\nSTRIPE_SECRET_KEY=sk_live_...\nJWT_SECRET=...'}
          value={secretText}
          onChange={(e) => setSecretText(e.target.value)}
          onDrop={handleDrop}
          onDragOver={(e) => e.preventDefault()}
        />
        <div className="drop-hint">
          <span>{filename ? `Loaded file: ${filename}` : 'Tip: Drag & drop a .env file directly into the box'}</span>
          <label className="file-btn">
            <Upload size={14} />
            Load .env file
            <input type="file" accept=".env,.txt,.json,.yaml,.yml,.pem,.key" onChange={handleFileInput} />
          </label>
        </div>
      </div>

      <div className="grid-3">
        <div className="field">
          <label htmlFor="ttl">Expires after</label>
          <select id="ttl" value={ttlSeconds} onChange={(e) => setTtlSeconds(Number(e.target.value))}>
            {TTL_OPTIONS.map((opt) => (
              <option key={opt.seconds} value={opt.seconds}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor="views">Max views</label>
          <select id="views" value={maxViews} onChange={(e) => setMaxViews(Number(e.target.value))}>
            {VIEW_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor="passphrase">Passphrase (optional)</label>
          <input
            id="passphrase"
            type="password"
            placeholder="Extra PBKDF2 lock"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
          />
        </div>
      </div>

      {error && (
        <div className="alert alert-error">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      <button type="button" className="btn btn-primary" disabled={loading} onClick={handleCreate}>
        <Lock size={17} />
        {loading ? 'Encrypting in browser...' : 'Encrypt & Generate One-Time Link'}
      </button>
    </main>
  );
}

function RevealView({ secretId, fragmentKey }: { secretId: string; fragmentKey: string }) {
  const [meta, setMeta] = useState<SecretMeta | null>(null);
  const [loading, setLoading] = useState(true);
  const [revealing, setRevealing] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [plaintext, setPlaintext] = useState<string | null>(null);
  const [burned, setBurned] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    const loadMeta = async () => {
      try {
        const res = await fetch(`/api/secrets/${secretId}/meta`);
        const data = (await res.json()) as SecretMeta & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || 'Secret not found or already burned.');
        }
        if (active) setMeta(data);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load secret.');
      } finally {
        if (active) setLoading(false);
      }
    };
    void loadMeta();
    return () => {
      active = false;
    };
  }, [secretId]);

  const handleReveal = async () => {
    if (!fragmentKey) {
      setError('Missing decryption key in URL fragment (#k=...). Ask the sender for the complete link.');
      return;
    }

    setRevealing(true);
    setError(null);

    try {
      const res = await fetch(`/api/secrets/${secretId}/reveal`, { method: 'POST' });
      const data = (await res.json()) as {
        ciphertext?: string;
        iv?: string;
        salt?: string;
        burned?: boolean;
        error?: string;
      };

      if (!res.ok || !data.ciphertext || !data.iv) {
        throw new Error(data.error || 'Secret has expired or already been burned.');
      }

      const decrypted = await decryptSecret({
        ciphertext: data.ciphertext,
        iv: data.iv,
        salt: data.salt,
        fragmentKey,
        passphrase,
      });

      setPlaintext(decrypted);
      setBurned(Boolean(data.burned));
    } catch (err) {
      setError(
        err instanceof DOMException
          ? 'Decryption failed — wrong passphrase or corrupted key.'
          : err instanceof Error
            ? err.message
            : 'Unable to decrypt secret.'
      );
    } finally {
      setRevealing(false);
    }
  };

  const handleCopy = async () => {
    if (!plaintext) return;
    await navigator.clipboard.writeText(plaintext);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    if (!plaintext) return;
    const blob = new Blob([plaintext], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = meta?.filename || '.env';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <main className="card">
        <p className="section-sub" style={{ margin: 0 }}>
          Checking encrypted vault...
        </p>
      </main>
    );
  }

  if (plaintext !== null) {
    return (
      <main className="card">
        <h2 className="section-title">Secret decrypted locally</h2>
        <p className="section-sub">
          {burned
            ? 'This secret has now been permanently burned from the server. Save it before closing this tab.'
            : 'Decrypted in your browser memory.'}
        </p>

        <pre className="secret-output">{plaintext}</pre>

        <div className="actions-row">
          <button type="button" className="btn btn-secondary" onClick={handleCopy}>
            {copied ? <Check size={16} /> : <Copy size={16} />}
            {copied ? 'Copied' : 'Copy secret'}
          </button>
          <button type="button" className="btn btn-secondary" onClick={handleDownload}>
            <Download size={16} />
            Download {meta?.filename || '.env'}
          </button>
          <a className="btn btn-secondary" href="/" style={{ textDecoration: 'none' }}>
            <Plus size={16} />
            Share a new secret
          </a>
        </div>
      </main>
    );
  }

  if (!meta) {
    return (
      <main className="card">
        <h2 className="section-title">Secret unavailable</h2>
        <div className="alert alert-error">
          <Flame size={18} />
          <span>{error || 'This secret does not exist, has expired, or was already burned.'}</span>
        </div>
        <div className="actions-row">
          <a className="btn btn-secondary" href="/" style={{ textDecoration: 'none' }}>
            <Plus size={16} />
            Create a new secret
          </a>
        </div>
      </main>
    );
  }

  return (
    <main className="card">
      <h2 className="section-title">Encrypted secret ready to reveal</h2>
      <p className="section-sub">
        Previewing this page does not burn the secret. Click below when you are ready to decrypt it.
      </p>

      <div className="meta-grid">
        <div className="meta-pill">
          <span>Remaining views</span>
          <strong>
            {meta.viewsLeft} / {meta.maxViews}
          </strong>
        </div>
        <div className="meta-pill">
          <span>Expires</span>
          <strong>{formatExpiry(meta.expiresAt)}</strong>
        </div>
        <div className="meta-pill">
          <span>Protection</span>
          <strong>{meta.hasPassphrase ? 'AES-256 + Passphrase' : 'AES-256-GCM'}</strong>
        </div>
      </div>

      {meta.hasPassphrase && (
        <div className="field" style={{ marginTop: 14 }}>
          <label htmlFor="unlock-pass">
            <KeyRound size={13} style={{ marginRight: 5, verticalAlign: 'middle' }} />
            Enter passphrase
          </label>
          <input
            id="unlock-pass"
            type="password"
            placeholder="Passphrase required to decrypt"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
          />
        </div>
      )}

      {meta.viewsLeft === 1 && (
        <div className="alert alert-warn">
          <AlertTriangle size={18} />
          <span>Warning: This is the final view. Revealing will permanently burn the secret from the server.</span>
        </div>
      )}

      {error && (
        <div className="alert alert-error">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      <button type="button" className="btn btn-primary" disabled={revealing} onClick={handleReveal}>
        <Eye size={17} />
        {revealing ? 'Decrypting...' : 'Reveal & Decrypt Secret'}
      </button>
    </main>
  );
}
