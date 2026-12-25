'use client';

// One-time soul-seed / recovery-phrase reveal after forge.
// Shows the phrase produced by createKeyVault — does not invent crypto.

import type { TypedWord } from '@/lib/identity/browser-identity';
import { Fragment, useState } from 'react';
import { solarEmber as E, solarGlass } from './solar-ember';
import { IdentitySeal } from '@/components/identity/IdentitySeal';

async function clearClipboard(clipboard: Pick<Clipboard, 'writeText'>) {
  try {
    await clipboard.writeText('');
  } catch {
    // Best effort. The browser may deny a delayed write.
  }
}

export async function copyRecoveryWords(words: string, clipboard: Pick<Clipboard, 'writeText'> = navigator.clipboard) {
  await clipboard.writeText(words);
  // Keep the timer alive after the reveal closes, without retaining the words.
  setTimeout(clearClipboard, 60_000, clipboard);
}

// App switching only changes visibility. Leaving the page or unmounting ends sign-up.
export function watchRecoveryPage(target: EventTarget, discard: () => void) {
  target.addEventListener('pagehide', discard);
  return () => {
    target.removeEventListener('pagehide', discard);
    discard();
  };
}

export function SoulSeedReveal({
  seedPhrase, fingerprint, positions, onBack, onContinue,
}: {
  seedPhrase: string;
  fingerprint: string;
  positions: readonly number[];
  onBack: () => void;
  onContinue: (typed: TypedWord[]) => Promise<string | undefined>;
}) {
  const [copied, setCopied] = useState(false);
  const [acked, setAcked] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');

  const copy = async () => {
    try {
      await copyRecoveryWords(seedPhrase);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* ignore */
    }
  };

  return (
    <div
      style={{
        minHeight: '100%',
        padding: '28px 18px 40px',
        background: E.bgCss,
        color: E.text,
        fontFamily: E.fontSans,
      }}
    >
      <div
        style={{
          ...solarGlass,
          maxWidth: 420,
          margin: '0 auto',
          padding: '28px 22px',
        }}
      >
        <div style={{ textAlign: 'center', marginBottom: 18 }}>
          <IdentitySeal fingerprint={fingerprint} size={88} label="Your seal" />
        </div>
        <button type="button" disabled={busy} onClick={onBack} style={{ color: E.muted }}>Back</button>
        {confirming ? (
          <form autoComplete="off" onSubmit={async event => {
            event.preventDefault();
            if (busy) return;
            const inputs = event.currentTarget.querySelectorAll('input');
            const typed = positions.map((index, i) => ({ index, word: inputs[i].value }));
            inputs.forEach(input => { input.value = ''; });
            setBusy(true);
            const error = await onContinue(typed);
            if (error) {
              setMessage(error);
              setBusy(false);
            }
          }}>
            <h1 style={{ fontFamily: E.fontSerif, fontSize: '1.85rem' }}>Confirm your words</h1>
            <p style={{ color: E.muted }}>Enter the words at these positions, counting from 1.</p>
            {positions.map(index => (
              <label key={index} style={{ display: 'block', margin: '16px 0' }}>
                Word {index + 1}
                <input required disabled={busy} data-position={index + 1} autoComplete="off"
                  autoCapitalize="none" autoCorrect="off" spellCheck={false}
                  style={{ width: '100%', padding: 10, background: E.bgCss, color: E.text, border: `1px solid ${E.borderLit}`, borderRadius: 10 }} />
              </label>
            ))}
            {message && <p role="alert">{message}</p>}
            <button type="submit" disabled={busy} className="ember-act"
              style={{ width: '100%', padding: 14, color: E.accent, border: `1px solid ${E.borderLit}`, borderRadius: 12 }}>
              {busy ? 'Creating identity…' : 'Continue'}
            </button>
            <button type="button" disabled={busy} style={{ marginTop: 16, color: E.muted }}
              onClick={() => { setConfirming(false); setMessage(''); }}>Show the words again</button>
          </form>
        ) : (
          <>
        <p
          style={{
            fontFamily: E.fontMono,
            fontSize: 10,
            letterSpacing: '0.16em',
            textTransform: 'uppercase',
            color: E.accent,
            margin: '0 0 8px',
            textAlign: 'center',
          }}
        >
          Recovery code · shown once
        </p>
        <h1
          style={{
            fontFamily: E.fontSerif,
            fontWeight: 400,
            fontSize: '1.85rem',
            margin: '0 0 10px',
            textAlign: 'center',
            color: E.text,
          }}
        >
          Write this down.
        </h1>
        <p style={{ color: E.muted, fontSize: 13, lineHeight: 1.5, margin: '0 0 16px', textAlign: 'center' }}>
          Anyone who has these words can rebuild your keys, act as you and read messages waiting for you, without your phone. Keep them on paper, somewhere only you can reach. To restore on this app today you also need your .svrnty backup file. Shown once — this is <strong style={{ color: E.text }}>not</strong> your everyday passphrase.
        </p>
        <div
          data-testid="seed-phrase-display"
          translate="no"
          style={{
            background: 'rgba(15,10,6,.85)',
            border: `1px solid ${E.borderLit}`,
            borderRadius: 12,
            padding: 16,
            fontFamily: E.fontMono,
            fontSize: 13,
            color: E.text,
            lineHeight: 1.75,
            marginBottom: 10,
            userSelect: 'all',
            boxShadow: `inset 0 0 24px ${E.accent}14`,
          }}
        >
          {seedPhrase.split(' ').map((word, i) => (
            <Fragment key={i}>
              {i > 0 && ' '}
              <span className="seed-word" data-n={i + 1}>{word}</span>
            </Fragment>
          ))}
        </div>

        <button
          type="button"
          className="ember-act"
          data-flash={copied ? 'ok' : undefined}
          onClick={copy}
          style={{
            width: '100%',
            marginBottom: 14,
            padding: '10px 12px',
            borderRadius: 10,
            border: `1px solid ${E.border}`,
            background: copied ? 'color-mix(in srgb, var(--se-ok) 18%, transparent)' : 'transparent',
            color: copied ? E.ok : E.muted,
            fontFamily: E.fontSans,
            fontSize: 12,
            letterSpacing: '0.08em',
            textTransform: 'uppercase',
            cursor: 'pointer',
          }}
        >
          {copied ? 'Copied. This app clears the clipboard after 60 seconds if it can, so paste it somewhere safe now.' : 'Copy code'}
        </button>

        <label
          style={{
            display: 'flex',
            gap: 10,
            alignItems: 'flex-start',
            fontSize: 12,
            color: E.muted,
            marginBottom: 16,
            cursor: 'pointer',
          }}
        >
          <input
            type="checkbox"
            checked={acked}
            onChange={(e) => setAcked(e.target.checked)}
            style={{ marginTop: 2 }}
          />
          <span>I have written this down offline. I understand there is no email recovery.</span>
        </label>

        <button
          type="button"
          className="ember-act"
          onClick={() => setConfirming(true)}
          disabled={!acked}
          style={{
            width: '100%',
            padding: '14px 16px',
            borderRadius: 12,
            border: `1px solid ${E.borderLit}`,
            background: `linear-gradient(180deg, ${E.accent}33, ${E.accent2}22)`,
            color: E.accent,
            fontFamily: E.fontSans,
            fontSize: 13,
            letterSpacing: '0.1em',
            textTransform: 'uppercase',
            cursor: acked ? 'pointer' : 'not-allowed',
            opacity: acked ? 1 : 0.45,
            boxShadow: acked ? `0 0 28px ${E.accent}22` : 'none',
          }}
        >
          I have it. Continue.
        </button>
          </>
        )}
      </div>
    </div>
  );
}
