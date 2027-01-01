// Browser-side harness for the session-menu half of e2e/error-text.spec.ts: the real SessionAccountMenu over
// a doubled client-store. The store's clearAll throws an error whose message is typed text.
import { createRoot } from 'react-dom/client';
import { SessionAccountMenu } from '@/components/SessionAccountMenu';
import { installConsoleCapture } from './error-text-capture';

installConsoleCapture(window);

function mount() {
  const el = document.createElement('div');
  el.id = 'harness-root';
  document.body.appendChild(el);
  createRoot(el).render(
    <SessionAccountMenu activeFingerprint={'ab'.repeat(32)} activeName="Harness Owner" onLocked={() => undefined} />
  );
}

(window as unknown as { __menuHarness: object }).__menuHarness = { mount };
mount();
