// src/lib/trust/layout-memory-lock.ts
// The trust map's session layout is forgotten on LOCK, LOGOUT and IDENTITY SWITCH: lockSession and setActiveFingerprint
// (the one switch chokepoint that restore and import also use) fire the session-lock hooks. The positions encode bonds
// as closeness, so a locked page or the next owner holds none of them. Its own module so layout-memory.ts stays pure;
// TrustMap.tsx imports it for this one effect. Registered once, at module load: the hook list is append-only.
import { onSessionLock } from '@/lib/identity/client-store';
import { clearSessionLayouts } from './layout-memory';

onSessionLock(clearSessionLayouts);
