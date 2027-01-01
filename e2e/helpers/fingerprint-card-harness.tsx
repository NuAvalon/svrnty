// Browser-side harness for e2e/fingerprint-card.spec.ts: the real SovereignIdentityCard, drawn with a fixed
// 64-character fingerprint. The spec bundles it with esbuild and injects it into an empty page; nothing here
// talks to the network or the store.
import { createRoot } from 'react-dom/client';
import { SovereignIdentityCard } from '@/components/identity/SovereignIdentityCard';

export const CARD_FINGERPRINT = 'a1b2c3d4'.repeat(8); // exactly 64 hex chars

function mount() {
  const el = document.createElement('div');
  el.id = 'harness-root';
  el.style.width = '100%';
  document.body.appendChild(el);
  createRoot(el).render(
    <SovereignIdentityCard
      name="Harness Owner"
      fingerprint={CARD_FINGERPRINT}
      closedLine="A name only, no ways to reach you yet."
    />
  );
}

if (typeof window !== 'undefined') {
  (window as unknown as { __cardHarness?: { mount: typeof mount; fp: string } }).__cardHarness = { mount, fp: CARD_FINGERPRINT };
  mount();
}
