// Words for a link whose other side has not answered yet, on the contact's own page. The app knows only that it has not heard back: never why, and never that THEY did something wrong.
export const linkUnfinishedLine = (name: string): string => `The link with ${name} isn't finished yet. svrnty hasn't heard back from their phone.`;
export const LINK_SEND_AGAIN = 'Send again';
export const LINK_SENT = 'Sent.';
/** After a Send again that changed nothing. True in every case the notice shows: a new invite always makes a new set. */
export const linkStaysLine = (name: string): string => `If this stays, send ${name} a new invite.`;
export const LINK_SEND_FAILED = "Couldn't send. Check your connection, or try again in a little while.";
/** For the person who accepted: nobody answered while the invite could still be answered. */
export const inviteEndedLine = (name: string): string => `No answer came in time, so this invite has ended. Ask ${name} for a new invite.`;
/** For the person who accepted: the other side's answer was proven, and it came from another server. */
export const LINK_ELSEWHERE = "This link came from a different svrnty server, so it couldn't be finished. For now this app can only link with people on its own server.";
