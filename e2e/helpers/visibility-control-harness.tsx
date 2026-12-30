// Browser-side harness for e2e/visibility-control.spec.ts: the real ContactVisibilityControl over the in-memory book. The spec bundles it with esbuild and injects
// it into an empty page; it makes no request.
import { createRoot, type Root } from 'react-dom/client';
import { ContactVisibilityControl } from '@/components/contacts/ContactVisibilityControl';
import { setKnowReportSource } from '@/lib/trust/know-report-view';
import { book, releaseHeldReads, type FakeRow } from './visibility-fake-book';

const OWNER = '0'.repeat(64);
let root: Root | null = null;

// The default row is somebody the owner SHOWS: an answered 'shown' (nobody is shown without an answer). A test that means private passes per_contact_private: true, which always wins.
function put(fingerprint: string, name: string, share: Record<string, unknown>): void {
  const row: FakeRow = {
    id: `id-${fingerprint.slice(0, 4)}`, owner: OWNER, fingerprint, name, trust_level: 'trusted', trusted: true, blocked: false,
    metadata: { notes: 'kept', share_settings: { share_card: true, open_visibility: true, per_contact_private: false, know_choice: 'shown', ...share } },
  };
  book.rows = [...book.rows.filter((r) => r.fingerprint !== fingerprint), row];
}

/** Draws the control for one contact. Called again with another one it changes the person IN PLACE, as the book does when the owner picks the next card. */
function show(fingerprint: string, name: string): void {
  if (!root) {
    const host = document.createElement('div');
    host.id = 'visibility-host';
    document.body.append(host);
    root = createRoot(host);
  }
  root.render(<ContactVisibilityControl ownerFp={OWNER} contactFp={fingerprint} name={name} />);
}

/** What another tab of the app sends after it changed the book. A second channel object in this page is heard exactly as another tab's would be. */
function changedInAnotherTab(): void {
  const channel = new BroadcastChannel('svrnty:contacts');
  channel.postMessage({ ids: [], reason: 'ui-edit' });
  channel.close();
}

/** Puts a run of Know behind the card, or takes it away (null): whom it counts as private because their choice can't be read, and with whom only linking again helps. */
function knowRun(says: { unclear?: string[]; linkAgain?: string[] } | null): void {
  setKnowReportSource(says && {
    report: () => ({ bookUnreadable: false, leftOut: 0, unclear: says.unclear ?? [], stuck: null, noAnswers: false }),
    linkAgain: async (peer) => (says.linkAgain ?? []).includes(peer),
    onReport: () => () => {},
  });
}

const harness = { book, put, show, releaseHeldReads, changedInAnotherTab, knowRun };
export type VisibilityHarness = typeof harness;
(window as unknown as { __vis: VisibilityHarness }).__vis = harness;
