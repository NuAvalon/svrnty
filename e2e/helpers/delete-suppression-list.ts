import { expect, type Page } from '@playwright/test';

export async function deleteList(page: Page, owner: string) {
  await page.evaluate(async key => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open('svrnty');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction('settings', 'readwrite');
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error);
        tx.objectStore('settings').delete(key);
      });
    } finally { db.close(); }
  }, `suppression:${owner}`);
  expect((await page.evaluate(o => window.__sup.read(o), owner)).record).toBeNull();
}
