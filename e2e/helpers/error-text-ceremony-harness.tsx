// Browser-side harness for the ceremony half of e2e/error-text.spec.ts: the real Ceremony, with the relay
// and the card builder answered by test doubles (wired at bundle time). The doubles read their mode off the
// window so one bundle serves every scenario. Nothing here talks to the network.
import { createRoot } from 'react-dom/client';
import { Ceremony } from '@/components/Ceremony';
import { installConsoleCapture } from './error-text-capture';

installConsoleCapture(window);

const identity = { identity: { fingerprint: 'ab'.repeat(32), name: 'Harness Owner' } };

function mount() {
  const el = document.createElement('div');
  el.id = 'harness-root';
  document.body.appendChild(el);
  createRoot(el).render(<Ceremony identity={identity} contacts={[]} />);
}

(window as unknown as { __ceremonyHarness: object }).__ceremonyHarness = { mount };
mount();
