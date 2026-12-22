// ble-relay-router.ts — branch-local transport routing seam for the Android
// PoC. The security decision is fail-closed recipient blocking; the delivery
// decision is nearby BLE first, then an explicit/honest relay fallback.

import type { MeshContactEntry } from './contacts-mesh-directory';

export type DeliveryChannel = 'ble' | 'relay';
export type NearbyPeerMatch = {
  contact: MeshContactEntry;
  bleAddress: string;
  rssi?: number;
  window: number;
  matchedBy: 'contacts' | 'event';
};
export type RouteSendOptions = { prefer?: DeliveryChannel; allowRelayFallback?: boolean; meshOnly?: boolean };
export type RouteSendResult = {
  channel: DeliveryChannel;
  delivered: boolean;
  /** `ble-written` is only peer GATT-write acceptance; `relay-accepted` is
   *  only the remote relay API's validated queued acknowledgement. Neither is
   *  recipient-confirmed delivery or read confirmation, and local queueing is
   *  a separate unsent state that never sets `delivered`. */
  deliveryState?: 'ble-written' | 'relay-accepted' | 'failed';
  fallbackFrom?: 'ble';
  fallbackReason?: string;
  bleBytes?: number;
  relayStatus?: number;
  error?: string;
};
export type RoutePorts = {
  isBlocked: (fingerprint: string) => boolean;
  findNearbyPeer: (fingerprint: string) => NearbyPeerMatch | null;
  sendViaBle: (match: NearbyPeerMatch, payload: Uint8Array) => Promise<{ bytes: number }>;
  sendViaRelay: (contact: MeshContactEntry, payload: Uint8Array) => Promise<{ status: number }>;
};

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export async function routeMessageSend(
  contact: MeshContactEntry,
  payload: Uint8Array,
  ports: RoutePorts,
  opts?: RouteSendOptions,
): Promise<RouteSendResult> {
  let blocked = contact.blocked;
  try {
    blocked = blocked || ports.isBlocked(contact.fingerprint);
  } catch {
    blocked = true;
  }
  if (blocked) {
    return { channel: 'ble', delivered: false, deliveryState: 'failed', error: 'blocked: recipient refused' };
  }

  const relayAllowed = opts?.meshOnly === true ? false : opts?.allowRelayFallback !== false;
  if (opts?.meshOnly === true && opts.prefer === 'relay') {
    return { channel: 'relay', delivered: false, deliveryState: 'failed', error: 'mesh-only: relay disabled' };
  }

  let fallbackReason: string | undefined;
  if (opts?.prefer !== 'relay') {
    const match = ports.findNearbyPeer(contact.fingerprint);
    if (match) {
      try {
        const res = await ports.sendViaBle(match, payload);
        return { channel: 'ble', delivered: true, deliveryState: 'ble-written', bleBytes: res.bytes };
      } catch (e) {
        fallbackReason = errMsg(e);
        if (!relayAllowed) {
          return { channel: 'ble', delivered: false, deliveryState: 'failed', error: fallbackReason };
        }
      }
    } else if (!relayAllowed) {
      return { channel: 'ble', delivered: false, deliveryState: 'failed', error: 'no nearby BLE peer and relay fallback disabled' };
    }
  }

  try {
    const res = await ports.sendViaRelay(contact, payload);
    return {
      channel: 'relay',
      delivered: true,
      deliveryState: 'relay-accepted',
      ...(fallbackReason ? { fallbackFrom: 'ble' as const, fallbackReason } : {}),
      relayStatus: res.status,
    };
  } catch (e) {
    return {
      channel: 'relay',
      delivered: false,
      deliveryState: 'failed',
      ...(fallbackReason ? { fallbackFrom: 'ble' as const, fallbackReason } : {}),
      error: errMsg(e),
    };
  }
}
