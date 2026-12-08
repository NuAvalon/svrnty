// app/u/[name]/page.export.tsx — ANDROID-PORT
// Swapped in as page.tsx by scripts/android-build.sh during the static export
// (the in-tree page.tsx is parked aside). Static export emits a single
// placeholder page (u/_.html); the shell maps real URLs onto it and the
// client reads the slug from window.location.
import ProfileClient from './client';

export const dynamicParams = false;
export function generateStaticParams() {
  return [{ name: '_' }];
}

export default function ProfilePage() {
  return <ProfileClient />;
}
