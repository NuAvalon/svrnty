// app/[name]/page.export.tsx — ANDROID-PORT
// Swapped in as page.tsx by scripts/android-build.sh during the static export
// (the in-tree page.tsx — a server redirect — is parked aside). The middleware
// rewrite /:name → /u/:name doesn't exist in the static export, so the client
// component does the same redirect client-side.
import BareNameRedirect from './client';

export const dynamicParams = false;
export function generateStaticParams() {
  return [{ name: '_' }];
}

export default function Page() {
  return <BareNameRedirect />;
}
