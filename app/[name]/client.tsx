// app/[name]/client.tsx — ANDROID-PORT
'use client';

import { useEffect } from 'react';

export default function BareNameRedirect() {
  useEffect(() => {
    const slug = window.location.pathname.split('/').filter(Boolean).pop();
    if (slug) window.location.replace(`/u/${encodeURIComponent(slug)}`);
  }, []);
  return null;
}
