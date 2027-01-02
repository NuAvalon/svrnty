// e2e/helpers/keyless-backup-harness.ts
// Bundled by esbuild and injected into the page by e2e/keyless-backup.spec.ts. Signs up an identity whose keys come from the recovery words AND a second secret. The
// switch for that is off in the app, so no screen can make one; everything after the sign-up is the app's own. And it opens the file the screen made, with the
// file key that lies on this device.
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { getMyDeviceMailbox, initSessionKey, loadFileKey, loadKey, loadMailboxAuthRoot, loadPQKeys } from '@/lib/identity/client-store';
import { openV5 } from '@/lib/sync/vault-v5';

declare global {
  interface Window { __keyless: {
    signUp(name: string, unlockPassphrase: string): Promise<string>;
    /** Which of this device's secret keys lie in the opened file, and how many were looked for. The last list is the same search over the keys themselves. */
    secretsIn(file: number[], fingerprint: string, unlockPassphrase: string): Promise<{ found: string[]; control: string[] }>;
    open(file: number[], fingerprint: string, unlockPassphrase: string): Promise<Record<string, unknown>>;
  } }
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

window.__keyless = {
  async secretsIn(file, fp, pw) {
    const body = JSON.stringify(await this.open(file, fp, pw));
    const key = (await loadKey(fp))!, pq = await loadPQKeys(fp), root = (await loadMailboxAuthRoot(fp))!.root, w = (await loadFileKey(fp))!, box = (await getMyDeviceMailbox(fp))!.secrets;
    // ML-DSA's secret key starts with 32 public bytes: the search starts behind them (44 letters).
    const all: Record<string, string[]> = {
      armour: [key.privateKey.split('\n')[3]], passphrase: [key.passphrase], signing: [pq.signing.secretKey.slice(44, 84)], kem: [pq.kem.secretKey.slice(0, 40)],
      root: [hex(root), b64(root)], fileKey: [hex(w), b64(w)], boxX: [hex(box.x25519Sec), b64(box.x25519Sec)], boxM: [hex(box.mlkem1024Sec).slice(0, 48), b64(box.mlkem1024Sec).slice(0, 40)],
    };
    const inText = (t: string) => Object.entries(all).filter(([, s]) => s.some((x) => t.includes(x))).map(([n]) => n);
    return { found: inText(body), control: inText(Object.values(all).flat().join('|')) };
  },
  async signUp(name, unlockPassphrase) {
    return (await new BrowserIdentity().generateIdentity({ name, email: 'keyless@example.org' }, { twoHalfKeys: true, unlockPassphrase })).fingerprint;
  },
  async open(file, fingerprint, unlockPassphrase) {
    await initSessionKey(unlockPassphrase);
    return await openV5(new Uint8Array(file).buffer, (await loadFileKey(fingerprint))!) as Record<string, unknown>;
  },
};
