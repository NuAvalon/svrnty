// src/lib/sync/cloud/webdav.ts
// WebDAV adapter — stores encrypted vault on any WebDAV server.
// Works with: Nextcloud, Synology, ownCloud, any WebDAV-compatible server.
// This is the self-hosted option. No OAuth, no vendor, just a URL and credentials.
//
// Uses standard WebDAV methods: PROPFIND, GET, PUT, DELETE, MKCOL.
// Basic auth over HTTPS. The vault is encrypted before upload —
// the server admin sees a binary blob, nothing more.

import type { CloudAdapter, CloudConfig, CloudFile } from './adapter';
import { BACKUP_FILE_MAX_BYTES_PLACEHOLDER, CLOUD_LISTING_MAX_BYTES } from './size-limits';
import { listingTooLarge, readTextWithin, readWithin } from './within';

const VAULT_DIR = '/svrnty/';

export class WebDAVAdapter implements CloudAdapter {
  readonly name = 'WebDAV (Self-Hosted)';
  readonly provider = 'webdav' as const;

  private config: CloudConfig | null = null;
  private connected = false;
  private baseUrl = '';

  async connect(config: CloudConfig): Promise<void> {
    if (!config.webdavUrl) {
      throw new Error('WebDAV requires a server URL');
    }
    if (!config.username || !config.password) {
      throw new Error('WebDAV requires username and password');
    }

    // Normalize URL
    this.baseUrl = config.webdavUrl.replace(/\/+$/, '');

    // Test connection with PROPFIND on root
    const res = await this.request('PROPFIND', '/', null, {
      Depth: '0',
    });

    if (!res.ok && res.status !== 207) {
      throw new Error(`WebDAV connection failed: ${res.status} ${res.statusText}`);
    }

    // Ensure vault directory exists
    await this.ensureDirectory();

    this.config = config;
    this.connected = true;
  }

  async disconnect(): Promise<void> {
    this.config = null;
    this.connected = false;
    this.baseUrl = '';
  }

  isConnected(): boolean {
    return this.connected;
  }

  async list(): Promise<CloudFile[]> {
    this.requireConnected();

    const res = await this.request('PROPFIND', VAULT_DIR, null, {
      Depth: '1',
    });

    if (!res.ok && res.status !== 207) {
      if (res.status === 404) return [];
      throw new Error(`Failed to list files: ${res.status}`);
    }

    const xml = await readTextWithin(res, CLOUD_LISTING_MAX_BYTES, {
      makeTooLarge: listingTooLarge,
      missingBodyMessage: 'Failed to list files: unreadable response',
    });
    return this.parsePropfindResponse(xml);
  }

  async upload(data: ArrayBuffer, filename: string): Promise<string> {
    this.requireConnected();

    const path = `${VAULT_DIR}${filename}`;

    const res = await this.request('PUT', path, data, {
      'Content-Type': 'application/octet-stream',
    });

    if (!res.ok) {
      throw new Error(`Failed to upload file: ${res.status}`);
    }

    return path;
  }

  async download(fileId: string): Promise<ArrayBuffer> {
    this.requireConnected();

    const res = await this.request('GET', fileId);

    if (!res.ok) throw new Error(`Failed to download file: ${res.status}`);
    return readWithin(res, BACKUP_FILE_MAX_BYTES_PLACEHOLDER, { missingBodyMessage: 'Failed to download file: unreadable response' });
  }

  async delete(fileId: string): Promise<void> {
    this.requireConnected();

    const res = await this.request('DELETE', fileId);

    if (!res.ok && res.status !== 204) {
      throw new Error(`Failed to delete file: ${res.status}`);
    }
  }

  // --- Private ---

  private requireConnected() {
    if (!this.connected || !this.config) {
      throw new Error('Not connected to WebDAV server');
    }
  }

  private authHeader(): string {
    const credentials = `${this.config!.username}:${this.config!.password}`;
    // btoa is available in both browser and Node 16+
    const encoded = typeof btoa === 'function'
      ? btoa(credentials)
      : Buffer.from(credentials).toString('base64');
    return `Basic ${encoded}`;
  }

  private async request(
    method: string,
    path: string,
    body?: ArrayBuffer | null,
    extraHeaders?: Record<string, string>,
  ): Promise<Response> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: this.authHeader(),
      ...extraHeaders,
    };

    const init: RequestInit = { method, headers };
    if (body) init.body = body;

    return fetch(url, init);
  }

  private async ensureDirectory(): Promise<void> {
    // Try MKCOL — if directory exists, server returns 405 or 301 (fine)
    const res = await this.request('MKCOL', VAULT_DIR);
    // 201 = created, 405 = already exists, both are fine
    if (!res.ok && res.status !== 405 && res.status !== 301) {
      // Some servers return 409 if parent doesn't exist
      if (res.status === 409) {
        throw new Error('WebDAV: parent directory does not exist. Check your URL.');
      }
    }
  }

  /**
   * Parse a PROPFIND response to extract file metadata.
   * WebDAV responses are XML (multistatus).
   */
  private parsePropfindResponse(xml: string): CloudFile[] {
    const files: CloudFile[] = [];
    const openTag = '<d:response>';
    const closeTag = '</d:response>';
    let at = 0;

    for (;;) {
      const open = indexOfTag(xml, openTag, at);
      if (open === -1) break;
      const contentStart = open + openTag.length;
      const close = indexOfTag(xml, closeTag, contentStart);
      if (close === -1) break;
      const entry = this.parsePropfindEntry(xml.slice(contentStart, close));
      if (entry) files.push(entry);
      at = close + closeTag.length;
    }

    return files;
  }

  private parsePropfindEntry(block: string): CloudFile | null {
    try {
      const hrefValue = tagValue(block, 'href');
      if (hrefValue === null) return null;

      let href: string;
      try {
        href = decodeURIComponent(hrefValue);
      } catch {
        return null;
      }

      if (href.endsWith('/')) return null;
      if (!href.endsWith('.svrnty')) return null;

      const sizeValue = tagValue(block, 'getcontentlength');
      const modifiedValue = tagValue(block, 'getlastmodified');
      const typeValue = tagValue(block, 'getcontenttype');
      const name = href.split('/').pop() || href;

      return {
        id: href,
        name,
        size: sizeValue !== null ? parseInt(sizeValue) || 0 : 0,
        lastModified: this.parsePropfindDate(modifiedValue ?? undefined),
        mimeType: typeValue ?? 'application/octet-stream',
      };
    } catch {
      return null;
    }
  }

  private parsePropfindDate(value: string | undefined): string {
    if (!value) return '';
    const time = new Date(value).getTime();
    return Number.isFinite(time) ? new Date(time).toISOString() : '';
  }
}

const TAG_SEARCHES = new Map<string, RegExp>();

function indexOfTag(text: string, tag: string, from: number): number {
  let search = TAG_SEARCHES.get(tag);
  if (!search) {
    const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    search = new RegExp(escaped, 'gi');
    TAG_SEARCHES.set(tag, search);
  }
  search.lastIndex = Math.max(0, from);
  const found = search.exec(text);
  return found ? found.index : -1;
}

function tagValue(block: string, name: string): string | null {
  const openTag = `<d:${name}>`;
  const closeTag = `</d:${name}>`;
  const open = indexOfTag(block, openTag, 0);
  if (open === -1) return null;
  const valueStart = open + openTag.length;
  const close = indexOfTag(block, closeTag, valueStart);
  if (close === -1) return null;
  return block.slice(valueStart, close);
}
