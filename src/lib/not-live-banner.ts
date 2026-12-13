// The "svrnty isn't live yet" notice is on unless the server's environment says exactly SVRNTY_NOT_LIVE_BANNER=off.
// A missing, empty, misspelt or differently-cased value shows it: a lost setting must never hide the notice.
// app/layout.tsx reads it on every request, so changing it takes a container restart, never a rebuild.
export function showNotLiveBanner(path: string | null, setting: string | undefined): boolean {
  return path === '/' && setting !== 'off';
}
