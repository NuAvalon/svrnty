export const FILE_TOO_LARGE_MESSAGE = 'That file is too large to import.';
export const LISTING_TOO_LARGE_MESSAGE = 'The list of files in this folder is too long to read, so no backups can be shown from it. Nothing in the folder was changed.';

export class FileTooLarge extends Error {
  constructor() {
    super(FILE_TOO_LARGE_MESSAGE);
    this.name = 'FileTooLarge';
  }
}

export class ListingTooLarge extends Error {
  constructor() {
    super(LISTING_TOO_LARGE_MESSAGE);
    this.name = 'ListingTooLarge';
  }
}

export class ResponseBodyMissing extends Error {
  constructor() {
    super('Response body is missing');
    this.name = 'ResponseBodyMissing';
  }
}

export function listingTooLarge(): Error {
  return new ListingTooLarge();
}

type SizedReadable = {
  size: number;
  arrayBuffer: () => Promise<ArrayBuffer>;
};

type ReadWithinOptions = {
  makeTooLarge?: () => Error;
  missingBodyMessage?: string;
};

function concatChunks(chunks: Uint8Array[], total: number): ArrayBuffer {
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out.buffer;
}

function cancelWithoutWaiting(cancel: () => Promise<unknown>): void {
  try {
    const cancelled = cancel();
    void cancelled?.catch?.(() => { });
  } catch { }
}

export async function openWithin(file: SizedReadable, max: number): Promise<ArrayBuffer> {
  if (file.size > max) throw new FileTooLarge();
  return file.arrayBuffer();
}

export async function readWithin(response: Response, max: number, options: ReadWithinOptions = {}): Promise<ArrayBuffer> {
  const makeTooLarge = options.makeTooLarge ?? (() => new FileTooLarge());
  const body = response.body;
  const lengthText = response.headers?.get?.('content-length');
  if (lengthText !== null && lengthText !== undefined && lengthText !== '') {
    const length = Number(lengthText);
    if (Number.isFinite(length) && length > max) {
      if (body) cancelWithoutWaiting(() => body.cancel());
      throw makeTooLarge();
    }
  }

  if (!body) {
    if (options.missingBodyMessage) throw new Error(options.missingBodyMessage);
    throw new ResponseBodyMissing();
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      total += chunk.byteLength;
      if (total > max) {
        cancelWithoutWaiting(() => reader.cancel());
        throw makeTooLarge();
      }
      chunks.push(chunk);
    }
  } finally {
    try { reader.releaseLock?.(); } catch { }
  }
  return concatChunks(chunks, total);
}

export async function readTextWithin(response: Response, max: number, options: ReadWithinOptions = {}): Promise<string> {
  return new TextDecoder().decode(await readWithin(response, max, options));
}

export function parseJsonWithin<T = unknown>(text: string, failureMessage: string): T {
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(failureMessage);
  }
}

export function requireJsonObject<T = Record<string, unknown>>(value: unknown, failureMessage: string): T {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(failureMessage);
  return value as T;
}

export function requireStringField(value: Record<string, unknown>, field: string, failureMessage: string): string {
  const fieldValue = value?.[field];
  if (typeof fieldValue !== 'string') throw new Error(failureMessage);
  return fieldValue;
}

export async function readJsonWithin<T = Record<string, unknown>>(
  response: Response,
  max: number,
  failureMessage: string,
  makeTooLarge?: () => Error,
): Promise<T> {
  const text = await readTextWithin(response, max, { missingBodyMessage: failureMessage, makeTooLarge });
  return requireJsonObject<T>(parseJsonWithin(text, failureMessage), failureMessage);
}
