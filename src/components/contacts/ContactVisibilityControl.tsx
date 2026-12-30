// src/components/contacts/ContactVisibilityControl.tsx
// The visibility switch for somebody who already is a contact: it reads what is stored, saves on the tap, and then shows what is stored again.
//   - It shows nothing until a read has resolved, and only ever the STORED value, never the tapped one.
//   - When the stored value can't be read the switch is off and unchangeable, with no sentence about what is set: unknown is not "private".
//     Only while Know runs, and only when its run says that it counts this person as private, the card says that (KnowCardNotices).
//   - "Couldn't save" appears only when nothing was saved.
import { useEffect, useRef, useState } from 'react';
import { emitContactChange, subscribeContactChanges } from '@/lib/contacts/contact-events';
import type { Visibility } from '@/lib/contacts/contact-visibility';
import { setContactVisibility, storedContactVisibility, storedHandLock, storedUnanswered } from '@/lib/contacts/set-contact-visibility';
import { isKnowLinesLive } from '@/lib/trust/know-lines-live';
import { KnowCardNotices } from '@/components/trust/KnowRunNotices';
import { VisibilitySwitch } from './VisibilitySwitch';
import { SAVABLE_CONTACT_ID } from '@/lib/contacts/is-svrn-contact';
import { assertBookOpens, UnreadableContactRows } from '@/lib/identity/client-store';
import { UNREADABLE_REFUSAL_LINE } from '@/components/contact-management-copy';

export interface ContactVisibilityControlProps {
  ownerFp: string;
  contactFp: string;
  /** The contact's name as the book holds it, blank included: the sentences have their own word for a blank name. */
  name: string;
}

type State = { read: 'pending' | 'ready' | 'error'; on: boolean; saveError: boolean; saving: boolean; locked: boolean; unanswered: boolean };
const PENDING: State = { read: 'pending', on: false, saveError: false, saving: false, locked: false, unanswered: false };
const stateOf = (stored: Visibility, saveError: boolean, locked: boolean, unanswered = false): State => ({
  read: stored === 'unreadable' ? 'error' : 'ready',
  on: stored === 'visible',
  saveError,
  saving: false,
  locked,
  unanswered,
});
/** What is stored, and whether the switch is held shut until the phones are linked ('unknown' is not locked: the unreadable state covers it). */
const readBoth = async (ownerFp: string, contactFp: string): Promise<[Visibility, boolean, boolean]> => {
  const [stored, lock, open] = await Promise.all([storedContactVisibility(ownerFp, contactFp), storedHandLock(ownerFp, contactFp), storedUnanswered(ownerFp, contactFp)]);
  return [stored, lock === 'locked', open];
};

// The save accepts only one form of a contact's id (SAVABLE_CONTACT_ID). For any other form the switch could never save, so it isn't offered.

/** One mount belongs to one person (the key), so nothing read or tapped for the last person can be on the screen for the next one. */
export function ContactVisibilityControl(props: ContactVisibilityControlProps) {
  if (!SAVABLE_CONTACT_ID.test(props.contactFp)) return null;
  return <OnePerson key={`${props.ownerFp}:${props.contactFp}`} {...props} />;
}

function OnePerson({ ownerFp, contactFp, name }: ContactVisibilityControlProps) {
  const [vis, setVis] = useState<State>(PENDING);
  const [refused, setRefused] = useState(false); // refused while a row of the book does not open
  // The newest read or save wins: an older answer that arrives late is dropped.
  const turn = useRef(0);
  const saving = useRef(false);

  useEffect(() => {
    const load = async () => {
      const mine = ++turn.current;
      const [stored, locked, unanswered] = await readBoth(ownerFp, contactFp);
      if (turn.current === mine) setVis((v) => stateOf(stored, v.saveError, locked, unanswered));
    };
    void load();
    // Changed somewhere else (another tab, an import): read again. A save that is running reads back by itself.
    const stop = subscribeContactChanges(() => { if (!saving.current) void load(); });
    return () => { turn.current++; stop(); };
  }, [ownerFp, contactFp]);

  const onToggle = async (next: boolean) => {
    if (vis.read !== 'ready' || vis.locked || saving.current) return;
    saving.current = true;
    const mine = ++turn.current;
    setVis((v) => ({ ...v, saving: true, saveError: false }));
    setRefused(false);
    let after: State;
    let saved = false;
    try {
      await assertBookOpens(ownerFp); // the whole book must open before the switch writes (a row that doesn't could be a blocked person's)
      const stored = await setContactVisibility(ownerFp, contactFp, next);
      after = stateOf(stored, false, (await storedHandLock(ownerFp, contactFp)) === 'locked');
      saved = true;
    } catch (err) {
      if (err instanceof UnreadableContactRows) setRefused(true); // the neutral line, never the error; nothing was written
      // Not saved, and only then does the screen say so. What is stored is read again, not assumed.
      const [stored, locked, unanswered] = await readBoth(ownerFp, contactFp);
      after = stateOf(stored, true, locked, unanswered);
    }
    if (turn.current === mine) setVis(after);
    // The rest of the app holds its own copies of the book: tell it, before this control listens again.
    if (saved) emitContactChange({ ids: [], reason: 'ui-edit' });
    saving.current = false;
  };

  if (vis.read === 'pending') return null;
  return (
    <>
      <VisibilitySwitch
        name={name}
        checked={vis.read === 'ready' && vis.on}
        disabled={vis.read === 'error' || vis.saving}
        showOffState={vis.read === 'ready'}
        lockedUntilLinked={vis.read === 'ready' && vis.locked}
        linesLive={isKnowLinesLive()}
        pending={isKnowLinesLive() && vis.read === 'ready' && vis.unanswered}
        saveError={vis.saveError && !refused}
        onToggle={(next) => void onToggle(next)}
      />
      {refused && <p role="status" data-testid="visibility-refused-unreadable" style={{ margin: '6px 0 0', fontSize: 13 }}>{UNREADABLE_REFUSAL_LINE}</p>}
      <KnowCardNotices contactFp={contactFp} name={name} choiceUnreadable={vis.read === 'error'} />
    </>
  );
}
