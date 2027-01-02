'use client';
// src/components/export/FileKeyRepair.tsx
// The one field that mends a phone whose key for locking backups is lost: the recovery words open the envelope that is HERE, and that one key is made again. The
// backup dialog shows it only after an export stopped for that reason. Nothing else is written, and the words leave this field with it.

import React, { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { FILE_KEY_REPAIR } from './vault-export-copy';

export function FileKeyRepair({ fingerprint, onRepaired }: { fingerprint: string; onRepaired: () => void }) {
  const [words, setWords] = useState('');
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState(false);
  const gone = useRef(false);
  useEffect(() => { gone.current = false; return () => { gone.current = true; }; }, []);

  const repair = async () => {
    if (busy || !words.trim()) return;
    setBusy(true);
    setRefused(false);
    let ok = false;
    try {
      const { repairFileKey } = await import('@/components/recovery/repairFileKey');
      await repairFileKey(fingerprint, words);
      ok = true;
    } catch { /* one sentence for all of them: which part didn't fit isn't for somebody who is guessing */ }
    if (gone.current) return;
    setBusy(false);
    if (!ok) { setRefused(true); return; }
    setWords('');
    onRepaired();
  };

  return (
    <div className="space-y-2" data-testid="file-key-repair">
      <Label htmlFor="file-key-repair-words">{FILE_KEY_REPAIR.label}</Label>
      <Input
        id="file-key-repair-words" value={words} onChange={(e) => setWords(e.target.value)} placeholder={FILE_KEY_REPAIR.placeholder}
        autoComplete="off" autoCapitalize="none" spellCheck={false} disabled={busy} data-testid="file-key-repair-words"
        onKeyDown={(e) => { if (e.key === 'Enter') void repair(); }}
      />
      {refused && <p role="alert" className="text-sm" data-testid="file-key-repair-refused">{FILE_KEY_REPAIR.refused}</p>}
      <Button type="button" onClick={() => void repair()} disabled={busy || !words.trim()} data-testid="file-key-repair-button">{FILE_KEY_REPAIR.button}</Button>
    </div>
  );
}
