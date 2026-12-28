// Run: npx tsx --test src/lib/sync/cloud/cloud-size-limit.test.ts
/* eslint-disable @typescript-eslint/no-explicit-any -- test doubles and deliberately wrong inputs */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DropboxAdapter } from './dropbox';
import { GoogleDriveAdapter } from './google-drive';
import { ICloudAdapter } from './icloud';
import { LocalFileAdapter } from './local-file';
import { WebDAVAdapter } from './webdav';
import { BACKUP_FILE_MAX_BYTES_PLACEHOLDER, CLOUD_LISTING_MAX_BYTES } from './size-limits';
import { FileTooLarge, FILE_TOO_LARGE_MESSAGE, ListingTooLarge, LISTING_TOO_LARGE_MESSAGE } from './within';

const oversizedBackupLength = String(BACKUP_FILE_MAX_BYTES_PLACEHOLDER + 1);
const jsonResponse = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'content-type': 'application/json' } });
const oversizedBackupResponse = () => new Response(new Uint8Array(0), { headers: { 'content-length': oversizedBackupLength } });
const isFileTooLarge = (err: unknown) => err instanceof FileTooLarge && (err as Error).message === FILE_TOO_LARGE_MESSAGE;
const isListingTooLarge = (err: unknown) => err instanceof ListingTooLarge && !(err instanceof FileTooLarge) && (err as Error).message === LISTING_TOO_LARGE_MESSAGE && (err as Error).message !== FILE_TOO_LARGE_MESSAGE;

async function withFetch<T>(impl: typeof fetch, run: () => Promise<T>): Promise<T> {
  const real = globalThis.fetch;
  globalThis.fetch = impl;
  try { return await run(); } finally { globalThis.fetch = real; }
}

function queueFetch(responses: Response[]): { fn: typeof fetch; calls: number } {
  const state = { calls: 0 };
  const fn = (async () => {
    const response = responses[state.calls];
    state.calls++;
    if (!response) throw new Error('unexpected extra fetch');
    return response;
  }) as typeof fetch;
  return { fn, get calls() { return state.calls; } } as { fn: typeof fetch; calls: number };
}

function liveDropbox(): DropboxAdapter {
  const adapter = new DropboxAdapter() as any;
  adapter.config = { accessToken: 'token' };
  adapter.connected = true;
  return adapter as DropboxAdapter;
}

function liveGoogle(): GoogleDriveAdapter {
  const adapter = new GoogleDriveAdapter() as any;
  adapter.config = { accessToken: 'token' };
  adapter.connected = true;
  return adapter as GoogleDriveAdapter;
}

function liveWebdav(): WebDAVAdapter {
  const adapter = new WebDAVAdapter() as any;
  adapter.config = { webdavUrl: 'https://dav.example', username: 'u', password: 'p' };
  adapter.connected = true;
  adapter.baseUrl = 'https://dav.example';
  return adapter as WebDAVAdapter;
}

test('Dropbox backup download: an over-limit answer refuses as FileTooLarge itself before anything is handed on', async () => {
  const q = queueFetch([jsonResponse({ path_display: '/svrnty/vault.svrnty' }), oversizedBackupResponse()]);
  let handedOn = false;
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveDropbox().download('vault-id').then(() => { handedOn = true; }),
      isFileTooLarge,
    );
  });
  assert.equal(q.calls, 2);
  assert.equal(handedOn, false);
});

test('Google Drive backup download: an over-limit answer refuses as FileTooLarge itself before anything is handed on', async () => {
  const q = queueFetch([oversizedBackupResponse()]);
  let handedOn = false;
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveGoogle().download('vault-id').then(() => { handedOn = true; }),
      isFileTooLarge,
    );
  });
  assert.equal(q.calls, 1);
  assert.equal(handedOn, false);
});

test('WebDAV backup download: an over-limit answer refuses as FileTooLarge itself before anything is handed on', async () => {
  const q = queueFetch([oversizedBackupResponse()]);
  let handedOn = false;
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveWebdav().download('/svrnty/vault.svrnty').then(() => { handedOn = true; }),
      isFileTooLarge,
    );
  });
  assert.equal(q.calls, 1);
  assert.equal(handedOn, false);
});

test('iCloud backup download: the wrapper catch passes FileTooLarge through unchanged, so the owner reads the one sentence', async () => {
  const adapter = new ICloudAdapter() as any;
  adapter.connected = true;
  adapter.database = {
    fetchRecords: async () => ({ records: [{ fields: { vault: { value: { downloadURL: 'https://icloud.example/asset' } } } }] }),
  };
  const q = queueFetch([oversizedBackupResponse()]);
  await withFetch(q.fn, async () => {
    await assert.rejects((adapter as ICloudAdapter).download('record-name'), isFileTooLarge);
  });
  assert.equal(q.calls, 1);
});

test('local getFile() result: the size is checked before arrayBuffer and FileTooLarge is itself', async () => {
  let reads = 0;
  const adapter = new LocalFileAdapter() as any;
  adapter.connected = true;
  adapter.fileHandle = {
    getFile: async () => ({
      name: 'vault.svrnty',
      size: BACKUP_FILE_MAX_BYTES_PLACEHOLDER + 1,
      lastModified: 0,
      arrayBuffer: async () => { reads++; return new ArrayBuffer(0); },
    }),
  };
  await assert.rejects((adapter as LocalFileAdapter).download('local'), isFileTooLarge);
  assert.equal(reads, 0);
});


test('local picker getFile() result: FileTooLarge passes the picker catch unchanged instead of falling through to another import road', async () => {
  let reads = 0;
  const file = {
    name: 'vault.svrnty',
    size: BACKUP_FILE_MAX_BYTES_PLACEHOLDER + 1,
    lastModified: 0,
    arrayBuffer: async () => { reads++; return new ArrayBuffer(0); },
  };
  const realWindow = (globalThis as any).window;
  (globalThis as any).window = {
    showSaveFilePicker: async () => { throw new Error('unused'); },
    showOpenFilePicker: async () => [{ getFile: async () => file }],
  };
  try {
    const adapter = new LocalFileAdapter() as any;
    adapter.connected = true;
    await assert.rejects((adapter as LocalFileAdapter).download('local'), isFileTooLarge);
    assert.equal(reads, 0);
  } finally {
    if (realWindow === undefined) delete (globalThis as any).window;
    else (globalThis as any).window = realWindow;
  }
});


test('local file-input result: the size is checked before arrayBuffer and FileTooLarge is itself', async () => {
  let reads = 0;
  const file = {
    name: 'vault.svrnty',
    size: BACKUP_FILE_MAX_BYTES_PLACEHOLDER + 1,
    lastModified: 0,
    arrayBuffer: async () => { reads++; return new ArrayBuffer(0); },
  };
  const input: any = {
    files: [file],
    click() { void this.onchange?.(); },
  };
  const realDocument = (globalThis as any).document;
  (globalThis as any).document = { createElement: () => input };
  try {
    const adapter = new LocalFileAdapter() as any;
    adapter.connected = true;
    await assert.rejects((adapter as LocalFileAdapter).download('local'), isFileTooLarge);
    assert.equal(reads, 0);
  } finally {
    if (realDocument === undefined) delete (globalThis as any).document;
    else (globalThis as any).document = realDocument;
  }
});

test('Dropbox listing: a missing Content-Length does not trust the answer; the stream is counted and stopped at the listing cap', async () => {
  const over = CLOUD_LISTING_MAX_BYTES + 1;
  let cancelled = 0;
  let at = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (at++ === 0) controller.enqueue(new Uint8Array(over).fill(32));
      else controller.enqueue(new Uint8Array(1));
    },
    cancel() { cancelled++; },
  });
  const q = queueFetch([new Response(stream)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(liveDropbox().list(), isListingTooLarge);
  });
  assert.equal(cancelled, 1);
});


test('Google Drive listing: a missing Content-Length does not trust the answer; the stream is counted and stopped at the listing cap', async () => {
  const over = CLOUD_LISTING_MAX_BYTES + 1;
  let cancelled = 0;
  let sent = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (!sent) { sent = true; controller.enqueue(new Uint8Array(over).fill(32)); }
      else controller.enqueue(new Uint8Array(1));
    },
    cancel() { cancelled++; },
  });
  const q = queueFetch([new Response(stream)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(liveGoogle().list(), isListingTooLarge);
  });
  assert.equal(cancelled, 1);
});

test('WebDAV listing: a missing Content-Length does not trust the answer; the stream is counted and stopped at the listing cap', async () => {
  const over = CLOUD_LISTING_MAX_BYTES + 1;
  let cancelled = 0;
  let sent = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (!sent) { sent = true; controller.enqueue(new Uint8Array(over).fill(32)); }
      else controller.enqueue(new Uint8Array(1));
    },
    cancel() { cancelled++; },
  });
  const q = queueFetch([new Response(stream)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(liveWebdav().list(), isListingTooLarge);
  });
  assert.equal(cancelled, 1);
});

test('Dropbox token parse: a deep-input RangeError becomes the ordinary token failure, never a screen-crashing RangeError', async () => {
  const adapter = new DropboxAdapter() as any;
  adapter.config = { clientId: 'id', clientSecret: 'secret' };
  const q = queueFetch([jsonResponse({ access_token: 'x' })]);
  const realParse = JSON.parse;
  JSON.parse = (() => { throw new RangeError('Maximum call stack size exceeded'); }) as typeof JSON.parse;
  try {
    await withFetch(q.fn, async () => {
      await assert.rejects(
        (adapter as DropboxAdapter).handleAuthCallback('code', 'https://app.example/callback'),
        (err: unknown) => err instanceof Error && !(err instanceof RangeError) && err.message === 'Token exchange failed: unreadable response',
      );
    });
  } finally {
    JSON.parse = realParse;
  }
});

test('Google token parse: a deep-input RangeError becomes the ordinary token failure, never a screen-crashing RangeError', async () => {
  const adapter = new GoogleDriveAdapter() as any;
  adapter.config = { clientId: 'id', clientSecret: 'secret' };
  const q = queueFetch([jsonResponse({ access_token: 'x' })]);
  const realParse = JSON.parse;
  JSON.parse = (() => { throw new RangeError('Maximum call stack size exceeded'); }) as typeof JSON.parse;
  try {
    await withFetch(q.fn, async () => {
      await assert.rejects(
        (adapter as GoogleDriveAdapter).handleAuthCallback('code', 'https://app.example/callback'),
        (err: unknown) => err instanceof Error && !(err instanceof RangeError) && err.message === 'Token exchange failed: unreadable response',
      );
    });
  } finally {
    JSON.parse = realParse;
  }
});

test('an over-limit listing carries the folder-listing sentence byte for byte, never the file sentence or advice', async () => {
  assert.equal(LISTING_TOO_LARGE_MESSAGE, 'The list of files in this folder is too long to read, so no backups can be shown from it. Nothing in the folder was changed.');
  const over = CLOUD_LISTING_MAX_BYTES + 1;
  const q = queueFetch([new Response(new Uint8Array(over).fill(32), { headers: { 'content-length': String(over) } })]);
  await withFetch(q.fn, async () => {
    await assert.rejects(liveWebdav().list(), isListingTooLarge);
  });
});

test('Dropbox download with no body is the ordinary download failure, not an empty backup', async () => {
  const q = queueFetch([jsonResponse({ path_display: '/svrnty/vault.svrnty' }), new Response(null)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveDropbox().download('vault-id'),
      (err: unknown) => err instanceof Error && err.message === 'Failed to download file: unreadable response',
    );
  });
  assert.equal(q.calls, 2);
});

test('Google Drive download with no body is the ordinary download failure, not an empty backup', async () => {
  const q = queueFetch([new Response(null)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveGoogle().download('vault-id'),
      (err: unknown) => err instanceof Error && err.message === 'Failed to download file: unreadable response',
    );
  });
  assert.equal(q.calls, 1);
});

test('WebDAV download with no body is the ordinary download failure, not an empty backup', async () => {
  const q = queueFetch([new Response(null)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveWebdav().download('/svrnty/vault.svrnty'),
      (err: unknown) => err instanceof Error && err.message === 'Failed to download file: unreadable response',
    );
  });
  assert.equal(q.calls, 1);
});

test('WebDAV listing with no body is the ordinary listing failure, not a list with no backups', async () => {
  const q = queueFetch([new Response(null)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      liveWebdav().list(),
      (err: unknown) => err instanceof Error && err.message === 'Failed to list files: unreadable response',
    );
  });
  assert.equal(q.calls, 1);
});

test('Dropbox valid JSON of the wrong shape becomes the ordinary listing failure: null root, null entry, and missing text name', async () => {
  for (const value of [null, { entries: [null] }, { entries: [{ '.tag': 'file' }] }]) {
    const q = queueFetch([jsonResponse(value)]);
    await withFetch(q.fn, async () => {
      await assert.rejects(
        liveDropbox().list(),
        (err: unknown) => err instanceof Error && err.message === 'Failed to list files: unreadable response',
      );
    });
  }
});

test('Google Drive valid JSON of the wrong shape becomes the ordinary listing failure: null root, null entry, and missing text name', async () => {
  for (const value of [null, { files: [null] }, { files: [{}] }]) {
    const q = queueFetch([jsonResponse(value)]);
    await withFetch(q.fn, async () => {
      await assert.rejects(
        liveGoogle().list(),
        (err: unknown) => err instanceof Error && err.message === 'Failed to list files: unreadable response',
      );
    });
  }
});

test('token and upload JSON missing their required text fields become their ordinary unreadable-answer failures', async () => {
  const dropbox = new DropboxAdapter() as any;
  dropbox.config = { clientId: 'id', clientSecret: 'secret' };
  const q = queueFetch([jsonResponse({})]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      (dropbox as DropboxAdapter).handleAuthCallback('code', 'https://app.example/callback'),
      (err: unknown) => err instanceof Error && err.message === 'Token exchange failed: unreadable response',
    );
  });

  const google = liveGoogle();
  const uploadResponse = jsonResponse({});
  const uploadFetch = (async () => uploadResponse) as typeof fetch;
  const realList = (google as any).list;
  (google as any).list = async () => [];
  try {
    await withFetch(uploadFetch, async () => {
      await assert.rejects(
        google.upload(new ArrayBuffer(1), 'vault.svrnty'),
        (err: unknown) => err instanceof Error && err.message === 'Failed to upload file: unreadable response',
      );
    });
  } finally {
    (google as any).list = realList;
  }
});

test('iCloud download with no body is the ordinary iCloud download failure, not an empty backup', async () => {
  const adapter = new ICloudAdapter() as any;
  adapter.connected = true;
  adapter.database = {
    fetchRecords: async () => ({ records: [{ fields: { vault: { value: { downloadURL: 'https://icloud.example/asset' } } } }] }),
  };
  const q = queueFetch([new Response(null)]);
  await withFetch(q.fn, async () => {
    await assert.rejects(
      (adapter as ICloudAdapter).download('record-name'),
      (err: unknown) => err instanceof Error && err.message === 'Failed to download from iCloud: unreadable response',
    );
  });
  assert.equal(q.calls, 1);
});
