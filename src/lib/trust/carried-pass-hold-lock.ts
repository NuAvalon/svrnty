// src/lib/trust/carried-pass-hold-lock.ts
// #1105 M1c: the giver's held carried passes (each holds a pair key K) are forgotten on LOCK, LOGOUT and IDENTITY SWITCH: lockSession and
// setActiveFingerprint (the one switch chokepoint that restore and import also use) fire the session-lock hooks. Its own module so
// carried-pass-hold.ts imports nothing; grow-gate.ts (the only filler of the hold) imports it for this one effect. Registered once, at
// module load: the hook list is append-only.
import { onSessionLock } from '@/lib/identity/client-store';
import { clearAllHolds } from './carried-pass-hold';

onSessionLock(clearAllHolds);
