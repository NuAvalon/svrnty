// e2e/helpers/mutual-contact-harness.ts
// Bundled by esbuild and injected into the page by e2e/verify-binds-key.spec.ts. It writes the two things the Trust tap reads to decide a contact is MUTUAL, through the store's own
// functions (the same ones the unit tests use): the pass the owner ISSUED to the person (issueGatePass) and the pass the person ISSUED to the owner (setOutboundGatePass). Nothing here
// stands in for the thing under test: the Trust tap, the Verify sheet and the confirmation are the real screens.
import { initSessionKey, listIdentities, issueGatePass, setOutboundGatePass, listTrustGrants } from '@/lib/identity/client-store';

declare global {
  interface Window {
    __mu: {
      init(passphrase: string): Promise<void>;
      owner(): Promise<string>;
      /** I admitted them: a pass was issued TO them. */
      iAdmittedThem(owner: string, peer: string): Promise<void>;
      /** They admitted me: a pass FROM them is held. */
      theyAdmittedMe(owner: string, peer: string): Promise<void>;
      /** Who the owner has granted Trust to, read from the sealed record (the thing the Trust tap writes). */
      grants(owner: string): Promise<string[]>;
    };
  }
}

window.__mu = {
  init: (p) => initSessionKey(p) as unknown as Promise<void>,
  owner: async () => (await listIdentities())[0]?.fingerprint ?? '',
  iAdmittedThem: async (owner, peer) => { await issueGatePass(owner, peer); },
  grants: (owner) => listTrustGrants(owner),
  theyAdmittedMe: (owner, peer) =>
    setOutboundGatePass(owner, { peer, passId: '00ab'.repeat(8), pass: '00ab'.repeat(16), peerMailboxId: 'mbx2_' + 'ab'.repeat(32), seq: 1 }, async () => false),
};
