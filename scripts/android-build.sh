#!/usr/bin/env bash
# android-build.sh — static-export the app for the Capacitor shell.
#
# Server-only surface (app/api, app/beacon-dev route handlers) cannot be
# statically exported and must not ship inside the APK — it is the relay-
# facing blind server. The script parks those directories for the duration
# of `next build` and restores them afterward (trap covers failure paths).
set -euo pipefail
cd "$(dirname "$0")/.."

PARKLOT=.android-park
PARK=()
PARKED_PAGES=()
PARKED_FILES=()
park() { if [ -d "$1" ]; then mkdir -p "$PARKLOT"; mv "$1" "$PARKLOT/$(basename "$1")"; PARK+=("$1"); fi; }

# Single-file variant of park_page for app/layout.tsx: dev's layout calls
# headers() for per-request CSP nonces, which fails `next build` under
# output:'export'. layout.export.tsx is the same file minus the headers()
# call — scripts/android-csp.cjs stamps SHA-256 CSP hashes post-export.
park_file() {
  local f="$1" key="$2" swap="${3:-}"
  [ -f "$f" ] || return 0
  mkdir -p "$PARKLOT"
  mv "$f" "$PARKLOT/$key"
  [ -n "$swap" ] && cp "$swap" "$f"
  PARKED_FILES+=("$f:$key")
}

# Dynamic routes need placeholder params for the export, but those params must
# NOT exist in the in-tree page.tsx (Next requires route config to be a static
# literal, and dynamicParams=false would 404 real slugs on the web build). The
# export variants live in page.export.tsx and are swapped in only here.
park_page() {
  local d="app/$1" key="$2"
  [ -f "$d/page.tsx" ] || return 0
  mkdir -p "$PARKLOT"
  mv "$d/page.tsx" "$PARKLOT/$key"
  cp "$d/page.export.tsx" "$d/page.tsx"
  PARKED_PAGES+=("$1:$key")
}

restore() {
  local spec rel key
  for spec in "${PARKED_PAGES[@]+"${PARKED_PAGES[@]}"}"; do
    rel="${spec%%:*}"; key="${spec##*:}"
    [ -f "$PARKLOT/$key" ] && mv -f "$PARKLOT/$key" "app/$rel/page.tsx"
  done
  for spec in "${PARKED_FILES[@]+"${PARKED_FILES[@]}"}"; do
    rel="${spec%%:*}"; key="${spec##*:}"
    [ -f "$PARKLOT/$key" ] && mv -f "$PARKLOT/$key" "$rel"
  done
  for d in "${PARK[@]+"${PARK[@]}"}"; do
    [ -d "$PARKLOT/$(basename "$d")" ] && mv "$PARKLOT/$(basename "$d")" "$d"
  done
}
trap restore EXIT

park app/api
park app/beacon-dev

park_page "[name]" name-page
park_page "u/[name]" u-name-page
park_page "c/[code]" c-code-page

park_file app/layout.tsx layout app/layout.export.tsx

SVRNTY_ANDROID=1 npx next build

# Hash-lock CSP into every exported page (see script header for the rationale).
node scripts/android-csp.cjs

echo "export done → out/"
