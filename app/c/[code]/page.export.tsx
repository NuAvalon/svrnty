// app/c/[code]/page.export.tsx — ANDROID-PORT
// Swapped in as page.tsx by scripts/android-build.sh during the static export
// (the in-tree page.tsx is parked aside). Static export emits c/_.html; the
// client component parses its own full URL so the placeholder param is inert.
import RelayCeremonyClient from './client';

export const dynamicParams = false;
export function generateStaticParams() {
  return [{ code: '_' }];
}

export default function RelayCeremonyPage() {
  return <RelayCeremonyClient />;
}
