// app/local/page.tsx — ANDROID-PORT dev surface.
// Exercises the two native bridges end-to-end WITHOUT touching any sealed
// path: the BLE pipe moves caller-supplied bytes, the picker returns
// phonebook rows for invite targeting. Nothing here mints, opens, or
// modifies a svrnty identity, key, or envelope.
'use client';

import { useState } from 'react';
import { Capacitor } from '@capacitor/core';
import { pickContact, hasNativeContacts } from '@/lib/android/contacts';
import {
  bleAvailable, hostBlob, stopHosting, drainInbox,
  scanPeers, pullBlob, pushBlob, bytesToB64, b64ToBytes,
  type BlePeer,
} from '@/lib/android/ble';


const enc = new TextEncoder();
const dec = new TextDecoder();

export default function LocalPage() {
  const [log, setLog] = useState<string[]>([]);
  const [peers, setPeers] = useState<BlePeer[]>([]);
  const say = (s: string) => setLog((l) => [`${new Date().toISOString().slice(11, 19)} ${s}`, ...l].slice(0, 40));

  const native = Capacitor.isNativePlatform();

  async function onPick() {
    const c = await pickContact();
    if (!c || c.cancelled) { say('pick cancelled'); return; }
    say(`picked: ${c.name} | phones=${c.phones.join(',')} | emails=${c.emails.join(',')}`);
  }

  async function onHost() {
    const payload = enc.encode(`svrnty-local-hello ${Date.now()}`);
    await hostBlob(payload);
    say(`hosting ${payload.length}B on BLE outbox (service 5a7a0001)`);
  }

  async function onScan() {
    say('scanning 8s…');
    const p = await scanPeers(8000);
    setPeers(p);
    say(`scan done: ${p.length} svrnty peer(s)`);
  }

  async function onPull(deviceId: string) {
    try {
      const blob = await pullBlob(deviceId);
      say(`pulled ${blob.length}B from ${deviceId}: "${dec.decode(blob).slice(0, 80)}"`);
    } catch (e) {
      say(`pull failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onPush(deviceId: string) {
    try {
      const payload = enc.encode(`hello-back ${Date.now()}`);
      await pushBlob(deviceId, payload);
      say(`pushed ${payload.length}B to ${deviceId} inbox`);
    } catch (e) {
      say(`push failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onDrain() {
    const r = await drainInbox();
    if (!r) { say('inbox empty'); return; }
    say(`inbox: ${r.payload.length}B from ${r.fromDevice}: "${dec.decode(r.payload).slice(0, 80)}"`);
  }

  const btn: React.CSSProperties = {
    border: '1px solid rgba(255,255,255,0.18)', borderRadius: 8,
    padding: '12px 18px', color: '#e8e4d9', fontSize: 13,
    fontFamily: "'Space Grotesk', sans-serif", background: 'transparent',
    cursor: 'pointer',
  };

  return (
    <div style={{ minHeight: '100vh', background: '#0a0a0f', color: '#e8e4d9', padding: 24, fontFamily: "'Space Grotesk', sans-serif" }}>
      <h1 style={{ fontSize: 22, fontWeight: 300, letterSpacing: 2 }}>Local transport</h1>
      <p style={{ fontSize: 12, color: 'rgba(255,255,255,0.45)', maxWidth: 480 }}>
        ANDROID-PORT dev surface. Blob = caller-supplied bytes only — no keys,
        no envelopes, no identities move through this page. Platform:{' '}
        {native ? 'native' : 'web (bridges inert)'} · contacts: {String(hasNativeContacts())} · ble: {String(bleAvailable())}
      </p>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', margin: '16px 0' }}>
        <button style={btn} onClick={onPick}>Pick contact</button>
        <button style={btn} onClick={onHost}>Host blob</button>
        <button style={btn} onClick={stopHosting}>Stop hosting</button>
        <button style={btn} onClick={onScan}>Scan peers</button>
        <button style={btn} onClick={onDrain}>Drain inbox</button>
      </div>

      {peers.length > 0 && (
        <div style={{ marginBottom: 16 }}>
          {peers.map((p) => (
            <div key={p.deviceId} style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6, fontSize: 13 }}>
              <code>{p.deviceId}</code> {p.name ?? ''}
              <button style={btn} onClick={() => onPull(p.deviceId)}>pull</button>
              <button style={btn} onClick={() => onPush(p.deviceId)}>push</button>
            </div>
          ))}
        </div>
      )}

      <pre style={{ fontSize: 11, color: 'rgba(255,255,255,0.55)', whiteSpace: 'pre-wrap' }}>
        {log.join('\n')}
      </pre>
    </div>
  );
}
