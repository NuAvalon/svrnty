// app/u/[name]/page.tsx
// There is no public directory. A single-segment path still lands here
// (middleware rewrites /:name → /u/:name) so the page can say so plainly.
import ProfileClient from './client';

export default function ProfilePage() {
  return <ProfileClient />;
}
