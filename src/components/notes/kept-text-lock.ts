// Lock and identity switch forget the texts a send left behind. Registered once, at module load: the hook list is append-only.
import { onSessionLock } from '@/lib/identity/client-store';
import { clearKeptTexts } from './kept-text';

onSessionLock(clearKeptTexts);
