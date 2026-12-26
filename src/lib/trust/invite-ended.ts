// src/lib/trust/invite-ended.ts
// Did my Accept of this person's invite end without an answer, with no link and no newer invite waiting? For one line on their page. False while pass exchange is off, and whenever it can't be read.
import { isPassExchangeLive } from '@/lib/claim-gates';
import { inviteHasEnded } from '@/lib/identity/client-store';

export async function inviteEndedUnanswered(owner: string, peer: string, live: () => boolean = isPassExchangeLive): Promise<boolean> {
  return live() ? inviteHasEnded(owner, peer) : false;
}
