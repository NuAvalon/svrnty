// app/c/[code]/page.tsx
// Landing route for shortcode relay links (svrnty.is/c/{code}#{key}).
// Logic lives in ./client — see that file for the parse/ceremony contract.
import RelayCeremonyClient from './client';

export default function RelayCeremonyPage() {
  return <RelayCeremonyClient />;
}
