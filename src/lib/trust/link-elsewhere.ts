// src/lib/trust/link-elsewhere.ts
// Did this person's proven answer to my NEWEST waiting set come from another svrnty server? An older one says nothing once a later invite was accepted, or a later link has won
// (`endsAt`): the page would go on saying that the link couldn't be finished. Read from the sealed set. False while pass exchange is off, and when it can't be read: nothing is claimed then.
import { isPassExchangeLive } from '@/lib/claim-gates';
import { readSecondSets } from '@/lib/identity/client-store';

export async function linkIsElsewhere(owner: string, peer: string, live: () => boolean = isPassExchangeLive): Promise<boolean> {
  if (!live()) return false;
  try {
    const r = await readSecondSets(owner);
    const newest = r.state === 'ok' ? r.value.filter((e) => e.peer === peer && e.state === 'waiting').at(-1) : undefined;
    return newest?.elsewhere === true && newest.endsAt === undefined;
  } catch {
    return false;
  }
}
