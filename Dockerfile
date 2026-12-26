FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_* are inlined into the CLIENT bundle at build time (they are NOT read at
# runtime), so a self-hoster's domain must be baked in HERE for client-side share links,
# QR codes, and slug URLs to point at their instance. Defaults to svrnty.is, so the
# managed build is unchanged. docker compose passes these from your .env — see
# docker-compose.yml and .env.example.
ARG NEXT_PUBLIC_SVRNTY_DOMAIN=svrnty.is
ARG NEXT_PUBLIC_SVRNTY_BASE_URL=
ENV NEXT_PUBLIC_SVRNTY_DOMAIN=${NEXT_PUBLIC_SVRNTY_DOMAIN}
ENV NEXT_PUBLIC_SVRNTY_BASE_URL=${NEXT_PUBLIC_SVRNTY_BASE_URL}
# Biometric device-unlock seam: default OFF (honest "coming soon"). A build passes 'true' ONLY
# after Flint crypto co-verify + Athena real-device test (e.g. the dev-test build). Unset /
# anything but 'true' → isBiometricSeamLive() is false, so prod stays honest even post-merge.
ARG NEXT_PUBLIC_BIOMETRIC_SEAM_LIVE=
ENV NEXT_PUBLIC_BIOMETRIC_SEAM_LIVE=${NEXT_PUBLIC_BIOMETRIC_SEAM_LIVE}
# Trust pilot opt-in: empty = OFF in every build. It turns the pilot on only in a dev build (a domain that starts with "dev.")
# and only for the exact value "true" (claim-gates.ts). Like every NEXT_PUBLIC_* it is inlined into the browser bundle here,
# so it must come in as a build argument: set on a running container, the server would see it and the bundle would not.
ARG NEXT_PUBLIC_TRUST_PILOT=
ENV NEXT_PUBLIC_TRUST_PILOT=${NEXT_PUBLIC_TRUST_PILOT}
# Two more flags the app reads at build time, both OFF when empty: the dev beacon wire (claim-gates.ts) and the beta redeem gate
# (is-beta-gate-on.ts). They used to be settable only by an env file in the build folder, which .dockerignore now keeps out.
ARG NEXT_PUBLIC_BEACON_LIVE=
ENV NEXT_PUBLIC_BEACON_LIVE=${NEXT_PUBLIC_BEACON_LIVE}
ARG NEXT_PUBLIC_SVRNTY_BETA_GATE=
ENV NEXT_PUBLIC_SVRNTY_BETA_GATE=${NEXT_PUBLIC_SVRNTY_BETA_GATE}
# Build provenance (git commit / branch / build time). Unlike the NEXT_PUBLIC_* vars
# above, these are NOT inlined into the bundle — /api/version reads them from
# process.env at runtime (that route is force-dynamic). NuAvalon/svrnty is a PUBLIC
# repo, so SHA/branch are non-secret and safe to expose. The deploy pipeline passes
# these via --build-arg GIT_SHA / GIT_BRANCH / BUILD_TIME (default "unknown" if omitted).
ARG GIT_SHA=unknown
ARG GIT_BRANCH=unknown
ARG BUILD_TIME=unknown
ENV BUILD_GIT_SHA=${GIT_SHA}
ENV BUILD_GIT_BRANCH=${GIT_BRANCH}
ENV BUILD_TIME=${BUILD_TIME}
RUN npm run build
# Drop dev-only dependencies from the runtime node_modules — `next start` needs prod
# deps only. Smaller image, smaller attack surface.
RUN npm prune --omit=dev

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 nextjs
# The relay mailbox store (RELAY_DB_PATH=/data/relay/mailbox.sqlite, durable since b327b2f, no in-memory
# fallback) lives on a named volume. Docker seeds an EMPTY named volume from this directory, ownership
# included, so it must exist here owned by nextjs; otherwise a fresh volume is root:root 0755 and the
# relay can't create its database (task #661).
RUN mkdir -p /data/relay && chown nextjs:nodejs /data/relay && chmod 0700 /data/relay
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
# Build provenance for the runtime stage. ARGs are stage-scoped in Docker, so re-declare
# them here — the same --build-arg values the pipeline passes populate both stages. These
# ENVs are what /api/version actually reads from process.env at request time (next start
# runs in THIS stage). Placed after the COPYs so a changed stamp only busts this tiny
# layer, not the copy-layer cache.
ARG GIT_SHA=unknown
ARG GIT_BRANCH=unknown
ARG BUILD_TIME=unknown
ENV BUILD_GIT_SHA=${GIT_SHA}
ENV BUILD_GIT_BRANCH=${GIT_BRANCH}
ENV BUILD_TIME=${BUILD_TIME}
USER nextjs
EXPOSE 3000
CMD ["npx", "next", "start", "-p", "3000"]
