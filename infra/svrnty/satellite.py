"""
Satellite — Lightweight relay for the Planet/Satellite trust network.

Always-online message queue. Holds public keys only, never private keys.
Accepts encrypted blobs while the planet (laptop) is offline.
Stateless relay — nothing to steal.

Phase 2: Dumb Relay — trust logic lives on the phone/planet.
Satellite = identity storage + message relay + bouncer list (allowed_senders).

Part of the svrnty + Cairn ecosystem.
"""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from collections import defaultdict

from fastapi import Depends, FastAPI, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

# Onion blind-router (K0 outer-peel / K1 route). mailbox_envelope only needs `cryptography` at import
# time (ML-KEM decap via liboqs is lazy-imported inside the peel path — the Dockerfile must install it
# for full mode). satellite_keys manages the satellite's own routing keypair.
from mailbox_envelope import MAILBOX_ENV_ALG, peel_onion, open_mailbox_envelope, seal_mailbox_envelope
from satellite_keys import ensure_satellite_keypair, load_satellite_keypair, verify_mlkem_available

# ── Config ────────────────────────────────────────────────

DATA_DIR = Path(os.environ.get("SATELLITE_DATA", "/data"))
DB_PATH = DATA_DIR / "satellite.db"
MAX_MESSAGE_SIZE = 64 * 1024  # 64KB per encrypted blob
# A mailbox is bounded by BYTES, not by a message count. At 500-1,500 contacts a phone receives 200-650 small cells a
# day, so a 1,000-message cap filled after 1.6-4.7 days offline while the bytes stayed tiny. Pending (unretrieved) bytes only.
# A starting value, meant to be changed.
MAILBOX_BYTES_CAP = 128 * 1024 * 1024
# One sender's pending bytes in one mailbox, so a single allowed sender can't fill it: a hundredth of the mailbox
# for now (~1.3 MiB: ~6,700 tiny updates or ~20 64 KB notes; 100 senders to fill a mailbox).
SENDER_BYTES_SHARE = MAILBOX_BYTES_CAP // 100
RETRIEVE_LIMIT_MAX = 200     # /retrieve pages (fetch, ack, fetch); one page is never the whole mailbox
MAX_BLOBS_PER_RENDEZVOUS = 64  # Track C: cap blobs per rendezvous tag R (ring-buffer, evict oldest). Only the two peers who share S_pair can derive R, so this bounds re-deposit churn / self-DoS without ever dropping the newest beacon.
# Track C: TTL is the PRIMARY bound on cumulative table growth for the unauthed rendezvous
# relay (size/per-R/rate-limit bound the shape, not the total). Sized to the
# client's {current, current-1} WEEKLY-epoch poll window (~2wk) NOT minutes: the relay is blind
# to a beacon's (sealed) epoch, so it GCs by deposit wall-clock, and a shorter TTL would delete
# a real beacon before an async / just-migrated peer polls it (breaks §46 rehydrate). Tunable.
RENDEZVOUS_TTL_SECONDS = int(os.environ.get("SATELLITE_RENDEZVOUS_TTL", str(15 * 86400)))
RETENTION_DAYS = int(os.environ.get("SATELLITE_RETENTION_DAYS", "30"))
# The audit log keeps 30 days. A fixed constant: no environment variable or request can widen it.
AUDIT_RETENTION_DAYS = 30
# A handshake that never finishes is kept until this is switched on (an idle-deletion rule that is not decided yet).
HANDSHAKE_IDLE_DELETE = False
# Undelivered-mailbox expiry: SINGLE source of truth for how long an UNRETRIEVED
# message survives before GC — consumed by /msg status (~L2242) and /msg/cleanup
# DELETE (~L2274), previously two independent hardcoded timedelta(days=30) literals
# that could silently desync. The onion-deposit TTL (below) clamps itself >= this so
# a route/reversal deposit never GCs before the mailbox it guards.
UNDELIVERED_MSG_TTL_DAYS = int(os.environ.get("SATELLITE_MSG_TTL_DAYS", "30"))
UNDELIVERED_MSG_TTL_SECONDS = UNDELIVERED_MSG_TTL_DAYS * 86400


def _parse_cleanup_interval(raw: Optional[str]) -> int:
    """SATELLITE_CLEANUP_INTERVAL_S: seconds between scheduled retention cleanups. DEFAULT 0 = OFF.

    A feature that deletes data ships off: it runs only where an operator sets a positive interval
    explicitly (self-host compose; prod/dev via the reviewed env apply). Unset, empty, 0, negative or
    unparseable all mean off. A positive value below CLEANUP_MIN_INTERVAL_S is raised to it, so a typo
    can't turn the satellite into a delete loop.
    With N uvicorn workers each runs its own loop: N runs per interval. Harmless (the deletes are
    idempotent and the stamp is replaced atomically); prod and self-host run one worker."""
    try:
        v = int((raw or "").strip() or "0")
    except ValueError:
        return 0
    return max(v, CLEANUP_MIN_INTERVAL_S) if v > 0 else 0


CLEANUP_MIN_INTERVAL_S = 3600


CLEANUP_INTERVAL_S = _parse_cleanup_interval(os.environ.get("SATELLITE_CLEANUP_INTERVAL_S"))


def _cleanup_start_refusal() -> Optional[str]:
    """Why the scheduled cleanup must NOT start, or None. A schedule turns a cutoff typo into recurring
    silent data loss: SATELLITE_MSG_TTL_DAYS=0 would delete every unacknowledged message on each run,
    and a negative value puts the cutoff in the future. Fail safe = no task, said in the startup line."""
    if UNDELIVERED_MSG_TTL_DAYS < 1:
        return f"SATELLITE_MSG_TTL_DAYS must be >= 1 (is {UNDELIVERED_MSG_TTL_DAYS})"
    if RETENTION_DAYS < 0:
        return f"SATELLITE_RETENTION_DAYS must be >= 0 (is {RETENTION_DAYS})"
    return None
CLEANUP_STAMP_NAME = "cleanup_last.json"
PORT = int(os.environ.get("PORT", "8100"))
SATELLITE_MODE = os.environ.get("SATELLITE_MODE", "registry")  # "registry" (T1) or "full" (T2)

# Onion blind-router (K0 outer-peel / K1 route). The satellite holds its OWN routing keypair
# (satellite_keys.py) to PEEL the OUTER shell; it can never read the device-sealed inner. Secret
# file (mode 0600) in the data volume — NOT in git. See satellite_keys.py threat-model note.
SATELLITE_KEY_PATH = Path(os.environ.get("SATELLITE_KEY_PATH", str(DATA_DIR / "satellite_mailbox_key.json")))
MAX_ONION_PER_ROUTE = 64  # per-route ring cap (evict oldest past cap; never drop the newest) — mirrors rendezvous
# TTL is the PRIMARY storage bound for the (unauthed-by-capability) route buckets: the relay is
# blind to the sealed inner and to the K1 window, so it GCs by deposit wall-clock. Sized to the
# recipient's route_id rotation/poll window with slack for an async/just-migrated peer. Tunable.
# Clamped >= UNDELIVERED_MSG_TTL_SECONDS BY CONSTRUCTION: an onion route/reversal
# deposit for an offline peer must never GC before that peer's undelivered mailbox
# expires (else the message outlives its route = undeliverable-but-not-expired, and a
# go-private reversal is silently lost). The env var can only RAISE the floor, never
# lower it below the mailbox expiry; default is the mailbox expiry itself (was 7d —
# that 7<30 default WAS the silent-reversal-loss band).
ONION_TTL_SECONDS = max(
    int(os.environ.get("SATELLITE_ONION_TTL", str(UNDELIVERED_MSG_TTL_SECONDS))),
    UNDELIVERED_MSG_TTL_SECONDS,
)
# Fail LOUD at import/boot if a future refactor ever removes the max() clamp — never
# silently reopen the band. raise (not assert): asserts strip under `python -O`.
# UNREACHABLE while the clamp above stands — intentional regression tripwire, do NOT
# "clean up the dead branch".
if ONION_TTL_SECONDS < UNDELIVERED_MSG_TTL_SECONDS:
    raise RuntimeError(
        f"INVARIANT VIOLATION: onion TTL {ONION_TTL_SECONDS}s < undelivered-mailbox "
        f"expiry {UNDELIVERED_MSG_TTL_SECONDS}s — route/reversal deposits would GC "
        f"before the mailbox they guard (silent reversal loss). Refusing to start."
    )


# ── Database ──────────────────────────────────────────────

def get_db() -> sqlite3.Connection:
    db = sqlite3.connect(str(DB_PATH))
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    # Every delete zeroes the freed bytes (messages, discovery sessions, finished handshakes, audit lines say who was with
    # whom). Set here, not left to the SQLite build's default, which differs between builds.
    db.execute("PRAGMA secure_delete=ON")
    return db


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS identities (
            fingerprint TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            signing_pk TEXT,
            encryption_pk TEXT,
            x25519_pk TEXT,
            mldsa65_pk TEXT,
            mlkem768_pk TEXT,
            pq_kem_pk TEXT,
            pq_sig_pk TEXT,
            crypto_version TEXT DEFAULT 'classical',
            key_version INTEGER DEFAULT 1,
            display_name TEXT,
            name TEXT,
            identity_type TEXT NOT NULL DEFAULT 'human',
            satellite_url TEXT,
            safeword TEXT,
            registered_at TEXT NOT NULL,
            last_seen TEXT
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL REFERENCES identities(fingerprint),
            sender_fingerprint TEXT,
            encrypted_blob TEXT NOT NULL,
            created_at TEXT NOT NULL,
            retrieved INTEGER DEFAULT 0,
            retrieved_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_messages_recipient
            ON messages(recipient, retrieved, created_at);

        -- Where a /send that may NOT reach the recipient goes (blocked, removed, unknown recipient, queue full),
        -- so it costs the satellite the same work as a real deposit and the sender can't tell the two apart. Never read,
        -- never delivered; each /send deletes rows older than SEND_SINK_TTL_SECONDS. No foreign key: the recipient may not exist.
        CREATE TABLE IF NOT EXISTS send_sink (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient TEXT NOT NULL,
            sender_fingerprint TEXT,
            encrypted_blob TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_send_sink_created ON send_sink(created_at);

        -- /send/batch nonce replay store: one row per (sender, nonce) inside the freshness window,
        -- pruned by ts. A reused nonce inside the window is a replay and the whole batch is refused.
        CREATE TABLE IF NOT EXISTS batch_nonces (
            sender_fingerprint TEXT NOT NULL,
            nonce TEXT NOT NULL,
            ts INTEGER NOT NULL,
            PRIMARY KEY (sender_fingerprint, nonce)
        );
        CREATE INDEX IF NOT EXISTS idx_batch_nonces_ts ON batch_nonces(ts);

        -- /contact-card/store's twin of send_sink, so a card for a recipient who blocked you (or
        -- that you blocked, or who doesn't exist) costs the same upsert as a real one. Never read; purged like send_sink.
        CREATE TABLE IF NOT EXISTS card_sink (
            owner_fingerprint TEXT NOT NULL,
            recipient_fingerprint TEXT NOT NULL,
            encrypted_card TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (owner_fingerprint, recipient_fingerprint)
        );
        CREATE INDEX IF NOT EXISTS idx_card_sink_updated ON card_sink(updated_at);

        -- Mailbox registry (spec §4.1 owner_sig pin). Stores ONLY the
        -- mailbox pubkeys + owner-proof epoch — NO durable user content (I-E / §4.1:
        -- never PSI/blinders/allow-block/graph). The book rehydrates the mailbox (§2);
        -- this row is a cache the book can rebuild. mailbox_fp = SHA256(x25519||mlkem1024).
        CREATE TABLE IF NOT EXISTS mailboxes (
            mailbox_fp TEXT PRIMARY KEY,
            x25519_pk TEXT NOT NULL,          -- 32B, lowercase hex
            mlkem1024_pk TEXT NOT NULL,       -- 1568B, lowercase hex
            owner_identity_fp TEXT NOT NULL,  -- register-time ownership ONLY, never routing (§4.5)
            epoch INTEGER NOT NULL DEFAULT 0, -- per-owner monotonic anti-replay
            registered_at TEXT NOT NULL,
            updated_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_mailboxes_owner
            ON mailboxes(owner_identity_fp, epoch);

        -- Sovereign trust-rendezvous (Track C, Charter §8.5). Blind relay of Ed25519-signed +
        -- PQ-hybrid-sealed trust beacons keyed by an opaque rendezvous tag R. R = HKDF over the
        -- two peers' X25519 DH secret + sorted DIDs + epoch (client-derived; the relay CANNOT
        -- compute R — no privkeys — nor open the sealed blob). Both peers collide at the symmetric
        -- R (multiple blobs per tag); the recipient's wrong-recipient->null envelope open is the
        -- client-side filter. NO identity/sender/graph stored — the relay stays blind (§8.5).
        CREATE TABLE IF NOT EXISTS rendezvous (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            r_tag TEXT NOT NULL,        -- base64 of the 32B rendezvous tag R (opaque to the relay)
            blob TEXT NOT NULL,         -- opaque signed+sealed beacon envelope (relay cannot open)
            blob_hash TEXT NOT NULL,    -- sha256(blob) hex — idempotent exact re-deposit dedup
            deposited_at TEXT NOT NULL,
            UNIQUE(r_tag, blob_hash)
        );

        CREATE INDEX IF NOT EXISTS idx_rendezvous_rtag
            ON rendezvous(r_tag, id);

        CREATE INDEX IF NOT EXISTS idx_rendezvous_deposited
            ON rendezvous(deposited_at);

        -- Onion blind-router route buckets (K0/K1). A peeled OUTER shell yields {route_id, inner};
        -- the still-device-sealed `inner` is deposited here keyed ONLY by the K1-blinded rotating
        -- route_id (16B, 32-hex). The relay stays blind: NO recipient identity, NO sender, NO stable
        -- mailbox_fp is stored (K0-1 strip is enforced on the peel output). inner is opaque — the
        -- satellite cannot open it (sealed to the recipient DEVICE, not the satellite).
        CREATE TABLE IF NOT EXISTS route_buckets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            route_id TEXT NOT NULL,     -- K1 blinded rotating route_id (32-hex; opaque routing tag)
            inner_json TEXT NOT NULL,   -- opaque device-sealed StrippedInner (relay cannot open)
            inner_hash TEXT NOT NULL,   -- sha256(inner_json) hex — idempotent exact re-deposit dedup
            deposited_at TEXT NOT NULL,
            UNIQUE(route_id, inner_hash)
        );

        CREATE INDEX IF NOT EXISTS idx_route_buckets_route
            ON route_buckets(route_id, id);

        CREATE INDEX IF NOT EXISTS idx_route_buckets_deposited
            ON route_buckets(deposited_at);

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            fingerprint TEXT,
            details TEXT,
            timestamp TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_timestamp
            ON audit_log(timestamp);

        CREATE TABLE IF NOT EXISTS allowed_senders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_fingerprint TEXT NOT NULL REFERENCES identities(fingerprint),
            sender_fingerprint TEXT NOT NULL,
            added_at TEXT NOT NULL,
            UNIQUE(owner_fingerprint, sender_fingerprint)
        );

        CREATE INDEX IF NOT EXISTS idx_allowed_owner
            ON allowed_senders(owner_fingerprint);

        -- Orders /allowed changes. A removal records the server time plus the signature window here; an add signed at or before it is refused, so an add that
        -- arrives after the removal it preceded cannot bring the row back. Rows expire (see ALLOWED_CLOCK_KEEP_SECONDS).
        CREATE TABLE IF NOT EXISTS allowed_clock (
            owner_fingerprint TEXT NOT NULL,
            sender_fingerprint TEXT NOT NULL,
            last_remove_unix INTEGER NOT NULL,
            PRIMARY KEY (owner_fingerprint, sender_fingerprint)
        );
        CREATE INDEX IF NOT EXISTS idx_allowed_clock_unix
            ON allowed_clock(last_remove_unix);

        CREATE TABLE IF NOT EXISTS candles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            candle_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(fingerprint, version)
        );

        CREATE INDEX IF NOT EXISTS idx_candles_fingerprint
            ON candles(fingerprint, version DESC);

        CREATE TABLE IF NOT EXISTS revocations (
            fingerprint TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL,
            successor TEXT,
            reason TEXT NOT NULL DEFAULT 'voluntary',
            signed_by TEXT NOT NULL,
            signature TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS rotation_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            old_fingerprint TEXT NOT NULL,
            new_fingerprint TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT 'voluntary',
            announcement TEXT NOT NULL,
            signature TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        );
        CREATE INDEX IF NOT EXISTS idx_rotation_old ON rotation_log(old_fingerprint);
        CREATE INDEX IF NOT EXISTS idx_rotation_new ON rotation_log(new_fingerprint);

        -- Single-use bind-nonce ledger (replay floor for /bind, satellite-direct).
        -- A /bind request carries a client-fresh nonce; the (fingerprint, nonce) pair
        -- is recorded here ONLY after the binding_sig verifies, so a forged/invalid
        -- request can never grow it (no DoS amplification). A replay of the same
        -- bind-tuple reuses (fp, nonce) -> PK collision -> rejected. PK scope is
        -- per-fingerprint because binding_sig is identity-key-bound: a nonce can only
        -- be consumed by a request already proven to own that identity, so cross-fp
        -- nonce burning is impossible. epoch is stored for future epoch-scoped GC
        -- (safe to prune a fp's nonces below its current epoch ONCE rotation bumps
        -- epoch; today identities.epoch is pinned 0 so a captured tuple stays valid
        -- indefinitely -> rows MUST be retained -> growth is one row per legit bind).
        CREATE TABLE IF NOT EXISTS bind_nonces (
            fingerprint TEXT NOT NULL,
            nonce TEXT NOT NULL,
            epoch INTEGER NOT NULL DEFAULT 0,
            consumed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
            PRIMARY KEY (fingerprint, nonce)
        );
        CREATE INDEX IF NOT EXISTS idx_bind_nonces_fp_epoch ON bind_nonces(fingerprint, epoch);
    """)

    # Migration: trust_commitments → allowed_senders (idempotent)
    try:
        db.execute("PRAGMA foreign_keys = OFF")  # disable during migration
        db.execute("SELECT 1 FROM trust_commitments LIMIT 1")
        # Table exists — migrate matched commitments
        matched = db.execute("""
            SELECT DISTINCT t1.committer_fingerprint AS owner,
                            t2.committer_fingerprint AS sender
            FROM trust_commitments t1
            JOIN trust_commitments t2 ON t1.commitment_hash = t2.commitment_hash
            WHERE t1.status = 'matched'
              AND t2.status = 'matched'
              AND t1.committer_fingerprint != t2.committer_fingerprint
        """).fetchall()
        now = datetime.now(timezone.utc).isoformat()
        known_fps = {r[0] for r in db.execute("SELECT fingerprint FROM identities").fetchall()}
        for row in matched:
            if row["owner"] in known_fps and row["sender"] in known_fps:
                db.execute(
                    "INSERT OR IGNORE INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
                    (row["owner"], row["sender"], now)
                )
        if matched:
            db.execute(
                "INSERT INTO audit_log (event, details, timestamp) VALUES (?, ?, ?)",
                ("migration_trust_to_allowed", f"migrated {len(matched)} matched pairs", now)
            )
        db.execute("DROP TABLE IF EXISTS trust_commitments")
        db.commit()
        db.execute("PRAGMA foreign_keys = ON")  # re-enable after migration
    except sqlite3.OperationalError:
        db.execute("PRAGMA foreign_keys = ON")  # re-enable even on skip
        pass  # trust_commitments doesn't exist — fresh install or already migrated

    # Migration: add PQ columns to identities (idempotent)
    # gated-A: sig_pubkey = bound per-request AUTH key (raw ed25519 as lowercase HEX —
    # uniform with registration for this NEW column; the legacy identity public_key
    # keeps its base64 encoding). epoch = clause-2 key-transition generation.
    for col, coltype in [("pq_kem_pk", "TEXT"), ("pq_sig_pk", "TEXT"), ("crypto_version", "TEXT DEFAULT 'classical'"),
                         ("sig_pubkey", "TEXT"), ("epoch", "INTEGER DEFAULT 0")]:
        try:
            db.execute(f"ALTER TABLE identities ADD COLUMN {col} {coltype}")
            db.commit()
        except sqlite3.OperationalError:
            pass  # column already exists

    db.close()


# ── Models ────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    fingerprint: str = Field(..., min_length=8, max_length=128)
    public_key: str = Field(..., min_length=32)  # Ed25519 signing public key
    encryption_pk: Optional[str] = Field(None, min_length=32)  # X25519/XWing encryption public key
    pq_kem_pk: Optional[str] = None  # ML-KEM-1024 public key (post-quantum key encapsulation)
    pq_sig_pk: Optional[str] = None  # ML-DSA-87 public key (post-quantum signatures)
    crypto_version: Optional[str] = Field("classical", pattern=r'^(classical|hybrid-v1)$')
    display_name: Optional[str] = None
    identity_type: str = Field("human", pattern=r'^(human|agent|hybrid)$')
    satellite_url: Optional[str] = None  # Where to reach this identity's satellite
    safeword: Optional[str] = None  # Anti-phishing safeword (stored encrypted for two-layer vault)
    signature: Optional[str] = Field(None, description="Required for key rotation — Ed25519 sig from EXISTING key")


class SendMessageRequest(BaseModel):
    recipient: str = Field(..., min_length=8, max_length=128)
    sender_fingerprint: str = Field(..., min_length=8, max_length=128)
    encrypted_blob: str = Field(..., max_length=MAX_MESSAGE_SIZE)
    signature: str = Field(..., description="Ed25519 sig proving sender owns the key: Sign(sk, sender_fingerprint:timestamp_minute)")


class SendBatchItem(BaseModel):
    recipient: str
    encrypted_blob: str  # no Pydantic max_length: an oversized blob must reach the handler for a clean 413


class SendBatchRequest(BaseModel):
    sender_fingerprint: str
    signature: str
    ts: Optional[int] = None
    nonce: Optional[str] = None
    items: list["SendBatchItem"]


class HeartbeatRequest(BaseModel):
    fingerprint: str = Field(..., min_length=8, max_length=128)
    signature: str = Field(..., description="Ed25519 signature proving key ownership")


class AllowedSenderRequest(BaseModel):
    """Add or remove a sender from the allowed list."""
    sender_fingerprint: str = Field(..., min_length=8, max_length=128)
    signature: str = Field(..., description="Ed25519 sig by the bound sig key over raw UTF-8 'svrnty-allowed-add:{owner}:{sender}:{unix}' (ADD) / 'svrnty-allowed-remove:{owner}:{sender}:{unix}' (REMOVE), no wrap; wire '{unix}:{b64sig}', +/-30s")


class RevokeRequest(BaseModel):
    """Revoke a key. Must be signed by the key being revoked."""
    fingerprint: str = Field(..., min_length=8, max_length=128)
    reason: str = Field("voluntary", pattern=r'^(voluntary|compromised)$')
    successor: Optional[str] = Field(None, min_length=8, max_length=128)
    signature: str = Field(..., description="Ed25519 sig proving ownership of the key being revoked")


# ── App ───────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    admin_key = os.environ.get("SATELLITE_ADMIN_KEY", "")
    if not admin_key or len(admin_key) < 20:
        raise RuntimeError("SATELLITE_ADMIN_KEY must be set (20+ chars) before starting satellite")
    init_db()
    mode_label = "REGISTRY (contacts only)" if SATELLITE_MODE == "registry" else "FULL (contacts + messaging)"
    print(f"[satellite] Mode: {mode_label} | SATELLITE_MODE={SATELLITE_MODE}")
    await refresh_proxy_names()
    print(f"[satellite] Trusted proxies: {sorted(trusted_proxies())} | "
          f"names={_csv_env('SATELLITE_TRUSTED_PROXY_NAMES') or 'none'}")

    # Onion blind-router: fail-fast if liboqs ML-KEM-1024 is missing/broken (else every /onion would
    # silently 400 at runtime), then mint the satellite's own routing keypair on first start (idempotent).
    if SATELLITE_MODE == "full":
        verify_mlkem_available()
        ensure_satellite_keypair(SATELLITE_KEY_PATH)
        _, _, _sat_fp = load_satellite_keypair(SATELLITE_KEY_PATH)
        print(f"[satellite] Blind-router keypair ready | mailbox_fp={_sat_fp[:16]}…")

    # F-SAT-6: Schedule periodic rate limiter cleanup to prevent memory growth
    import asyncio

    async def _rate_limiter_cleanup_loop():
        while True:
            await asyncio.sleep(300)  # every 5 minutes
            _rate_limiter.cleanup()

    cleanup_task = asyncio.create_task(_rate_limiter_cleanup_loop())
    retention_task = None
    refusal = _cleanup_start_refusal() if CLEANUP_INTERVAL_S > 0 else None
    if refusal:
        print(f"[satellite] Retention cleanup: OFF — {refusal}")
    elif CLEANUP_INTERVAL_S > 0:
        import random
        retention_task = asyncio.create_task(
            _retention_cleanup_loop(CLEANUP_INTERVAL_S, first_delay_s=random.uniform(0, 600)))
        print(f"[satellite] Retention cleanup: ON every {CLEANUP_INTERVAL_S}s")
    else:
        print("[satellite] Retention cleanup: OFF (set SATELLITE_CLEANUP_INTERVAL_S to enable)")
    yield
    cleanup_task.cancel()
    if retention_task is not None:
        retention_task.cancel()

app = FastAPI(
    title="Satellite Relay",
    description="Always-online message relay for the Planet/Satellite trust network. Public keys only — never holds private keys.",
    version="0.2.0",
    lifespan=lifespan,
)

CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "https://svrnty.is").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Authorization", "X-Admin-Key", "X-Signature", "X-Fingerprint"],
)


# ── Rate Limiting ─────────────────────────────────────────

# Per-IP sliding window. Limits per 60s window.
RATE_LIMITS = {
    "/register": 3,          # 3 registrations per minute per IP
    "/send/batch": 3,        # 3 batches per minute per IP (BEFORE "/send": prefix matching takes the first hit in dict order)
    "/send": 30,             # 30 messages per minute per IP
    "/mailbox": 10,          # 10 mailbox register/lookup per minute per IP — caps §4.1 register storage-bloat DoS (one identity -> unlimited rows).
    "/trust/psi/initiate": 3,  # 3 PSI initiations/min/IP — REAL route (@app.post at /trust/psi/initiate). "/psi/initiate" was a DEAD key: startswith() never matched "/trust/psi/initiate", so the whole /trust/psi/* family was UNTHROTTLED (fail-open). Fixed 2026-09-13.
    "/verify-email": 5,      # 5 verification attempts per minute per IP
    # Track C sovereign trust-rendezvous. deposit (write) is stricter than poll (which is
    # burst-y on a full-book refresh / migration rehydrate). Keys are the REAL route prefixes
    # (deposit before the general prefix so it wins the startswith match) — like the
    # "/trust/psi/initiate" key above (the dead "/psi/initiate" it replaced never matched).
    "/trust/rendezvous/deposit": 60,
    "/trust/rendezvous": 180,
    # Onion blind-router (K0/K1). deposit (peel+route) is stricter than poll (burst-y on a
    # route-window rehydrate). Keys are the REAL route prefixes (startswith match).
    "/onion": 60,             # POST outer-onion deposits per min per IP
    "/route": 180,            # GET route_id polls per min per IP, ALL routes together. A client that polls routes for each contact
                              # passes this quickly: size it before such a client is switched on.
    "/satellite/key": 30,     # GET satellite routing pubkey (clients cache it)
}
RATE_WINDOW = 60  # seconds


class RateLimiter:
    """In-memory sliding window rate limiter. No external dependencies."""

    def __init__(self):
        # {ip: {limited prefix: [timestamps]}}. The PREFIX, never the full path: a path can hold a route_id or a mailbox
        # id, and this map would then say which address asked for which one. It also makes every limit per address.
        self._hits: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))

    def check(self, ip: str, path: str) -> tuple[bool, int]:
        """Check if request is allowed. Returns (allowed, remaining)."""
        # Find matching rate limit (prefix match for parameterized routes)
        limit = key = None
        for prefix, lim in RATE_LIMITS.items():
            if path.startswith(prefix):
                limit, key = lim, prefix
                break
        if limit is None:
            return True, -1  # No rate limit for this path

        now = time.time()
        cutoff = now - RATE_WINDOW
        # Prune old entries
        hits = self._hits[ip][key] = [t for t in self._hits[ip][key] if t > cutoff]

        if len(hits) >= limit:
            return False, 0

        hits.append(now)
        return True, limit - len(hits)

    def cleanup(self):
        """Periodic cleanup of stale entries. Call from a background task."""
        now = time.time()
        cutoff = now - RATE_WINDOW * 2
        stale_ips = []
        for ip, paths in self._hits.items():
            for path in list(paths):
                paths[path] = [t for t in paths[path] if t > cutoff]
                if not paths[path]:
                    del paths[path]
            if not paths:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._hits[ip]


_rate_limiter = RateLimiter()


# Per-identity rate limiter for /send (contain compromised identity flooding)
IDENTITY_SEND_LIMIT = 10  # max sends per identity per minute
_identity_send_hits: dict[str, list[float]] = defaultdict(list)


def check_identity_send_rate(fingerprint: str) -> bool:
    """Returns True if allowed, False if rate-limited."""
    now = time.time()
    cutoff = now - RATE_WINDOW
    _identity_send_hits[fingerprint] = [t for t in _identity_send_hits[fingerprint] if t > cutoff]
    if len(_identity_send_hits[fingerprint]) >= IDENTITY_SEND_LIMIT:
        return False
    _identity_send_hits[fingerprint].append(now)
    return True


# ── Trusted proxies: who may set X-Forwarded-For ──────────────────────────
# EXACT addresses only, never a CIDR: on a shared docker network any container could otherwise
# claim to be the edge and spoof a client IP. Two sources, unioned with localhost:
#   SATELLITE_TRUSTED_PROXIES      comma list of exact IPs (a CIDR or junk entry is ignored); read at import
#   SATELLITE_TRUSTED_PROXY_NAMES  comma list of docker DNS names (e.g. "caddy,svrnty"), resolved OFF the
#                                  event loop (loop.getaddrinfo, _PROXY_RESOLVE_TIMEOUT s) and cached for
#                                  _PROXY_NAME_TTL s; refreshed by the rate-limit middleware when stale
# A name that does not resolve, times out, or resolves to more than one address contributes nothing
# (fail-closed: those requests key on the peer address, the pre-fix behaviour). Peer and client
# addresses are normalised (an IPv4-mapped ::ffff:a.b.c.d is a.b.c.d). The client IP is the RIGHTMOST
# X-Forwarded-For entry (the one the trusted hop wrote), and must parse as an IP.
_LOCAL_PROXIES = frozenset({"127.0.0.1", "::1"})
_PROXY_NAME_TTL = 30.0
_PROXY_RESOLVE_TIMEOUT = 2.0
_proxy_name_cache: dict = {"at": float("-inf"), "ips": frozenset()}


def _norm_ip(value: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def _csv_env(name: str) -> list[str]:
    return [p.strip() for p in os.environ.get(name, "").split(",") if p.strip()]


def _parse_static_trusted_proxies() -> frozenset:
    out = set(_LOCAL_PROXIES)
    for p in _csv_env("SATELLITE_TRUSTED_PROXIES"):
        ip = _norm_ip(p)
        if ip:
            out.add(ip)  # exact addresses only: "a.b.c.d/16" does not parse as an address
    return frozenset(out)


_STATIC_TRUSTED_PROXIES = _parse_static_trusted_proxies()


async def refresh_proxy_names(now: Optional[float] = None) -> frozenset:
    """Re-resolve SATELLITE_TRUSTED_PROXY_NAMES when the cache is stale; return the resolved set."""
    now = time.monotonic() if now is None else now
    c = _proxy_name_cache
    if now - c["at"] < _PROXY_NAME_TTL:
        return c["ips"]
    c["at"] = now  # claim the refresh first: concurrent requests keep the old set (no stampede)
    loop = asyncio.get_running_loop()
    names = _csv_env("SATELLITE_TRUSTED_PROXY_NAMES")

    async def resolve(name: str) -> frozenset:
        # ANY failure (gaierror, a timeout, or a malformed name, which raises UnicodeError from IDNA)
        # trusts that name for nothing: never a 500, never a failed startup.
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(name, None, proto=socket.IPPROTO_TCP),
                                           _PROXY_RESOLVE_TIMEOUT)
        except Exception:
            return frozenset()
        addrs = {a for a in (_norm_ip(info[4][0]) for info in infos) if a}
        return frozenset(addrs) if len(addrs) == 1 else frozenset()  # several addresses -> none

    results = await asyncio.gather(*(resolve(n) for n in names))  # concurrent: one timeout bounds the refresh
    failed = sum(1 for r in results if not r)
    if failed:
        print(f"[satellite] trusted proxy names: {failed} of {len(names)} did not resolve to exactly one address")
    c["ips"] = frozenset().union(*results) if results else frozenset()
    return c["ips"]


def trusted_proxies() -> frozenset:
    return _STATIC_TRUSTED_PROXIES | _proxy_name_cache["ips"]


def client_ip_for(peer_ip: str, forwarded: Optional[str]) -> str:
    """The rate-limit key: the trusted hop's rightmost X-Forwarded-For entry, else the peer address."""
    peer = _norm_ip(peer_ip) or peer_ip
    if forwarded and peer in trusted_proxies():
        return _norm_ip(forwarded.split(",")[-1]) or peer
    return peer

class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Extract client IP — only trust X-Forwarded-For from known proxies (M-1)
        peer_ip = request.client.host if request.client else "unknown"
        await refresh_proxy_names()
        client_ip = client_ip_for(peer_ip, request.headers.get("x-forwarded-for"))

        allowed, remaining = _rate_limiter.check(client_ip, request.url.path)
        # A batch is one batch-slot AND one send-slot: one call must never buy more send-throughput than one /send.
        if allowed and request.url.path == "/send/batch":
            send_allowed, _send_remaining = _rate_limiter.check(client_ip, "/send")
            if not send_allowed:
                allowed = False
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Try again later."},
                headers={"Retry-After": str(RATE_WINDOW)},
            )

        response = await call_next(request)
        if remaining >= 0:
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response


app.add_middleware(RateLimitMiddleware)


# ── PSI request-body cap (checked from the headers, BEFORE any byte of the body is read) ──
# The PSI routes take a sealed JSON body that FastAPI would otherwise read and parse whole, before
# any auth. Bound it by what the route can legitimately carry today: /respond holds two lists of at
# most 5000 elements (PSIRespondRequest), ~48 B each in JSON (base64 of 32 B), so the inner JSON is
# ~481 KB and the sealed body (base64 ct + envelope) ~644 KB. 1 MiB leaves headroom; it grows with
# the per-tier table when larger tiers land. A body-carrying method must state an exact
# Content-Length within the cap; chunked/any Transfer-Encoding, a missing, duplicate or non-numeric
# length are refused with 413. Body-less methods (GET/HEAD/DELETE/OPTIONS) pass unless they
# declare an oversized or chunked body.
PSI_MAX_BODY_BYTES = 1024 * 1024
_PSI_PATH_PREFIX = "/trust/psi/"
_BODYLESS_METHODS = frozenset({"GET", "HEAD", "DELETE", "OPTIONS"})


def psi_body_allowed(method: str, headers: list[tuple[bytes, bytes]]) -> bool:
    lengths = [v for k, v in headers if k.lower() == b"content-length"]
    if any(k.lower() == b"transfer-encoding" for k, _ in headers) or len(lengths) > 1:
        return False
    if not lengths:
        return method in _BODYLESS_METHODS
    raw = lengths[0].strip()
    return raw.isdigit() and int(raw) <= PSI_MAX_BODY_BYTES


class PSIBodyCapMiddleware:
    """Pure ASGI (not BaseHTTPMiddleware) so a refusal never touches `receive`: the body is not read."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith(_PSI_PATH_PREFIX) \
                and not psi_body_allowed(scope["method"], scope.get("headers", [])):
            await JSONResponse(status_code=413, content={"detail": "Request body too large or without a length"})(scope, receive, send)
            return
        await self.app(scope, receive, send)


app.add_middleware(PSIBodyCapMiddleware)  # added LAST = outermost: refuses before the rate limiter or any parse


# ── /send/batch request-body cap (same header-only pattern as the PSI cap above) ──
MAX_BATCH_BYTES = 16 * 1024 * 1024
MAX_BATCH_ITEMS = 2000
MAX_BATCH_BLOB_BYTES = 8 * 1024  # the 8 KB cell class — deliberately NOT /send's 64 KB
BATCH_FRESHNESS_WINDOW = 120     # seconds; one bound both ways on the timestamp and on the nonce rows
BATCH_SIGNATURE_LABEL = b"svrnty-send-batch-v1"


def batch_body_allowed(method: str, headers: list[tuple[bytes, bytes]]) -> bool:
    lengths = [v for k, v in headers if k.lower() == b"content-length"]
    if any(k.lower() == b"transfer-encoding" for k, _ in headers) or len(lengths) > 1:
        return False
    if not lengths:
        return method in _BODYLESS_METHODS
    raw = lengths[0].strip()
    return raw.isdigit() and int(raw) <= MAX_BATCH_BYTES


class BatchBodyCapMiddleware:
    """Pure ASGI (not BaseHTTPMiddleware) so a refusal never touches `receive`: the body is not read."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/send/batch" \
                and not batch_body_allowed(scope["method"], scope.get("headers", [])):
            await JSONResponse(status_code=413, content={"detail": "Request body too large or without a length"})(scope, receive, send)
            return
        await self.app(scope, receive, send)


app.add_middleware(BatchBodyCapMiddleware)  # outermost: refuses before the rate limiter or any parse


# ── Mode Guard ────────────────────────────────────────────

def require_full_mode():
    """FastAPI dependency — blocks messaging endpoints in registry mode."""
    if SATELLITE_MODE != "full":
        raise HTTPException(
            status_code=403,
            detail=f"Endpoint disabled in {SATELLITE_MODE} mode. Self-host a satellite for full messaging."
        )


TRUST_ROUTES_OFF = "Discovery is not enabled on this server."


def trust_routes_on() -> bool:
    return os.environ.get("SVRNTY_TRUST_ROUTES") == "1"


def require_trust_routes():
    """Blocks the discovery routes, and the list of who added me, unless the operator turned them on (SVRNTY_TRUST_ROUTES=1). They keep rows that name two
    people. The app hides them outside dev builds; this holds whatever a client sends. Not on deleting a session: taking a row
    away is never refused. Additions to /allowed ask the same setting themselves (add_allowed_sender)."""
    if not trust_routes_on():
        raise HTTPException(status_code=403, detail=TRUST_ROUTES_OFF)


# ── Helpers ───────────────────────────────────────────────

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def audit(db: sqlite3.Connection, event: str, fingerprint: str = None, details: str = None):
    """Append one audit_log row. Rows are kept AUDIT_RETENTION_DAYS (see _purge_audit); `details` must still NEVER name another party (no other fingerprint,
    not even a prefix) and never carry an id that joins to a row that does (message, handshake, PSI session, group). The
    owner's own fingerprint goes in `fingerprint`; the event name and the time are the fact; pure counts may go in details.
    test_audit_no_counterpart.py enforces this on every call site."""
    db.execute(
        "INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)",
        (event, fingerprint, details, now_iso())
    )


def _allowed_senders_hash(sender_fingerprints) -> str:
    """Injective hash of the allowed-senders SET for candle publication (C2).

    Replaces the raw allowed_senders list in the unauthenticated candle so the
    bouncer whitelist is never disclosed via GET /candle/{fp}. Set-semantics
    (dedup + byte-sort) => order- and collation-independent, matching
    candle_verify's set-equality. Length-prefixed TLV defeats the boundary-shift
    collision {"ab","c"} == {"a","bc"} that a naive join has.
    """
    fps = sorted({fp.encode("utf-8") for fp in sender_fingerprints})
    h = hashlib.sha256(b"svrnty-candle-allowed-v1")  # domain separation
    for fpb in fps:
        h.update(len(fpb).to_bytes(4, "big"))  # u32be length prefix
        h.update(fpb)
    return h.hexdigest()


def _audit_chain_hash(audit_rows) -> str:
    """Injective audit-chain hash (order-sensitive — it is a chain).

    Replaces the non-injective f"{event}:{details}:{timestamp}" concat whose ':'
    boundary can shift: [("x","y:z","t")] collides with [("x:y","z","t")] under
    the naive join but not here. NULL details -> b'' (not the string 'None').
    Rows must already be ORDER BY id.
    """
    h = hashlib.sha256(b"svrnty-audit-chain-v1")  # domain separation
    for a in audit_rows:
        for field in (a["event"], a["details"], a["timestamp"]):
            b = b"" if field is None else str(field).encode("utf-8")
            h.update(len(b).to_bytes(4, "big"))  # u32be length prefix
            h.update(b)
    return h.hexdigest()


def _get_display_name(db: sqlite3.Connection, fingerprint: str) -> str:
    """Get display name for a fingerprint, falling back to truncated fingerprint."""
    row = db.execute(
        "SELECT COALESCE(name, display_name) as name FROM identities WHERE fingerprint = ?",
        (fingerprint,)
    ).fetchone()
    return row["name"] if row and row["name"] else fingerprint[:8]


def reject_plaintext(blob: str) -> Optional[str]:
    """Reject messages that aren't properly encrypted.

    Returns an error message if the blob looks like plaintext, None if it passes.
    The satellite should NEVER store readable content — only encrypted blobs.
    """
    import base64
    import math

    # Must be base64-decodable
    try:
        raw = base64.b64decode(blob)
    except Exception:
        return "Message must be base64-encoded encrypted data"

    # Minimum size: Ed25519 signature (64) + nonce (24) + at least 1 byte payload
    if len(raw) < 89:
        return "Encrypted payload too small — check encryption"

    # Entropy check: encrypted data should have ~8 bits/byte entropy
    # Plaintext ASCII typically has 4-5 bits/byte
    #
    # Special case: if the blob decodes to a JSON envelope with a "ciphertext" field,
    # check entropy of the ciphertext (the actual encrypted data), not the JSON wrapper.
    # JSON structure has low entropy (~3.5) even when it contains encrypted values.
    check_bytes = raw
    try:
        import json as _json
        envelope = _json.loads(raw)
        if isinstance(envelope, dict) and "ciphertext" in envelope:
            # Valid encrypted envelope structure — trust it regardless of entropy.
            # Short messages produce short ciphertexts with low entropy due to
            # small sample size, but the structure proves encryption happened.
            # v1 classical envelope
            required_v1 = {"v", "from", "ephemeral_pk", "nonce", "ciphertext", "signature"}
            # v2 hybrid PQ envelope (uses ed_signature + pq_signature instead of signature)
            required_v2 = {"v", "from", "ephemeral_pk", "nonce", "ciphertext", "ed_signature", "pq_signature", "kem_ciphertext"}
            if required_v1.issubset(envelope.keys()) or required_v2.issubset(envelope.keys()):
                return None  # structurally valid envelope — pass
            ct_raw = base64.b64decode(envelope["ciphertext"])
            if len(ct_raw) >= 32:
                check_bytes = ct_raw
    except Exception:
        pass  # not JSON — check entropy on raw bytes as before

    if len(check_bytes) > 0:
        byte_counts = [0] * 256
        for b in check_bytes:
            byte_counts[b] += 1
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / len(check_bytes)
                entropy -= p * math.log2(p)
        # Encrypted data: entropy > 7.0. Plaintext: typically < 6.5
        if entropy < 6.5:
            return "Message appears to be plaintext — encrypt before sending"

    return None


MAX_DISPLAY_NAME = 64


def sanitize_display_name(name: Optional[str]) -> Optional[str]:
    """Sanitize display_name to prevent injection attacks (H-2)."""
    if name is None:
        return None
    import re as _re
    name = name.strip()[:MAX_DISPLAY_NAME]
    # Strip control characters (newlines, tabs, null bytes, etc.)
    name = _re.sub(r'[\x00-\x1f\x7f]', '', name)
    return name or None


# gated-A migration lever (operator-gated, default SECURE). False → per-request
# auth accepts ONLY tag#3 signed by the bound sig_pubkey. True → a bounded dual-accept
# window that ALSO accepts the legacy bare "{fp}:{unix|minute}" proof (identity key) so
# un-bound identities are not locked out. That bare branch is a live cross-context replay
# vector and MUST return to False (branch deleted) once every identity has bound a
# sig_pubkey. Env GATED_A_ACCEPT_LEGACY_BARE=1.
GATED_A_ACCEPT_LEGACY_BARE = os.environ.get("GATED_A_ACCEPT_LEGACY_BARE", "0") == "1"


def _psi_auth_preimage(fingerprint: str, unix_seconds: int) -> bytes:
    return f"svrnty-psi-auth:{fingerprint}:{unix_seconds}".encode()


def _allowed_add_preimage(owner_fp: str, sender_fp: str, unix_seconds: int) -> bytes:
    # Sender-bound consent preimage. Binds the SPECIFIC
    # (owner, sender) pair so a signature authorizing "add sender X" cannot be
    # replayed to add sender Y, nor a generic psi-auth sig replayed onto /allowed
    # (the request sender was previously unsigned). Owner-then-sender; canonical
    # lowercase-hex fps; single ASCII ':'; raw UTF-8, NO svrnty-psi-auth wrap.
    return f"svrnty-allowed-add:{owner_fp}:{sender_fp}:{unix_seconds}".encode()


def _allowed_remove_preimage(owner_fp: str, sender_fp: str, unix_seconds: int) -> bytes:
    # Twin of _allowed_add_preimage with a DISTINCT domain-tag so an add-sig can
    # never replay as a remove (or vice-versa). Same shape, same key axis.
    return f"svrnty-allowed-remove:{owner_fp}:{sender_fp}:{unix_seconds}".encode()


def verify_request_signature(fingerprint: str, signature: str, db: sqlite3.Connection) -> bool:
    """Verify a per-request PSI/trust auth signature.

    gated-A tag#3: Ed25519(sig_pubkey, "svrnty-psi-auth:{fp}:{unix_seconds}"), wire
    "{unix_seconds}:{base64_sig}", ±30s window. The AUTH key is the bound sig_pubkey
    (stored lowercase hex), NOT the identity key — domain-tagged so an ownership proof
    (tag#1) can never be replayed here (the live pre-gated-A bug).

    During a migration window (GATED_A_ACCEPT_LEGACY_BARE=1) the legacy untagged proof
    signed by the IDENTITY key is also accepted, but ONLY for an identity that has NOT bound
    a sig_pubkey, so un-bound identities keep working while a bound identity can never be
    authenticated by a replayable bare proof. That branch is removed once every identity
    has bound.
    """
    if not signature:
        return False
    # ── Revocation check (audit v2, Finding 2.1) ──
    revoked = db.execute(
        "SELECT revoked_at, reason FROM revocations WHERE fingerprint = ?",
        (fingerprint,)
    ).fetchone()
    if revoked:
        return False
    identity = db.execute(
        "SELECT public_key, sig_pubkey FROM identities WHERE fingerprint = ?",
        (fingerprint,)
    ).fetchone()
    if not identity:
        return False
    try:
        import base64
        sig_pubkey_hex = identity["sig_pubkey"] if "sig_pubkey" in identity.keys() else None

        # tag#3 — bound sig_pubkey; wire "{unix_seconds}:{b64sig}" (base64 has no ':')
        if ":" in signature and signature.split(":", 1)[0].isdigit():
            ts_str, sig_b64 = signature.split(":", 1)
            client_ts = int(ts_str)
            if abs(int(time.time()) - client_ts) > 30:
                return False  # replay / clock drift > 30s
            sig_bytes = base64.b64decode(sig_b64.replace(" ", "+"))
            if sig_pubkey_hex:
                try:
                    auth_pk = bytes.fromhex(sig_pubkey_hex)
                except ValueError:
                    auth_pk = None
                if auth_pk and _verify_with_key(auth_pk, sig_bytes,
                                                _psi_auth_preimage(fingerprint, client_ts)):
                    return True
            # migration-only fallback: legacy bare "{fp}:{unix}" signed by the identity key,
            # for UN-BOUND identities only (a bound identity authenticates with tag#3 or not at all)
            if GATED_A_ACCEPT_LEGACY_BARE and not sig_pubkey_hex:
                return _verify_with_key(base64.b64decode(identity["public_key"]),
                                        sig_bytes, f"{fingerprint}:{client_ts}".encode())
            return False

        # legacy bare base64 (minute window) — migration-only, default OFF, UN-BOUND identities only
        if GATED_A_ACCEPT_LEGACY_BARE and not sig_pubkey_hex:
            idpk = base64.b64decode(identity["public_key"])
            sig_bytes = base64.b64decode(signature.replace(" ", "+"))
            ts_minute = int(time.time()) // 60
            for offset in (0, -1):
                if _verify_with_key(idpk, sig_bytes, f"{fingerprint}:{ts_minute + offset}".encode()):
                    return True
        return False
    except Exception:
        return False


def verify_allowed_change_signature(
    owner_fp: str,
    sender_fp: str,
    signature: str,
    db: sqlite3.Connection,
    preimage_fn,
) -> bool:
    """Verify a sender-bound consent signature for /allowed add|remove.

    Hard cutover: the signature MUST commit to the exact
    (owner, sender) pair via preimage_fn — there is NO svrnty-psi-auth fallback and
    NO GATED_A legacy branch here. This closes the cross-endpoint replay where a
    generic owner-liveness (psi-auth) signature could be replayed onto /allowed with
    an attacker-chosen sender (the request body/path sender was previously unsigned).

    Auth key = the bound sig_pubkey (same envelope as tag#3 psi-auth), NOT the
    identity public_key. Dedicated to add/remove_allowed_sender — deliberately does
    NOT touch the shared verify_request_signature (psi/initiate, /trust/*, /mailbox,
    and the /allowed GET list all depend on it). The preimage is reconstructed from
    the owner/sender strings exactly as transmitted (path + body), so the bytes match
    the client's signature verbatim — no server-side re-normalization.
    """
    if not signature:
        return False
    # The owner (the authorizer whose list is mutated) must not be revoked.
    revoked = db.execute(
        "SELECT revoked_at, reason FROM revocations WHERE fingerprint = ?",
        (owner_fp,)
    ).fetchone()
    if revoked:
        return False
    identity = db.execute(
        "SELECT sig_pubkey FROM identities WHERE fingerprint = ?",
        (owner_fp,)
    ).fetchone()
    if not identity:
        return False
    try:
        import base64
        sig_pubkey_hex = identity["sig_pubkey"] if "sig_pubkey" in identity.keys() else None
        if not sig_pubkey_hex:
            return False  # hard cutover: an unbound identity cannot authorize /allowed
        # wire "{unix_seconds}:{b64sig}" (base64 has no ':'), ±30s window
        if ":" not in signature or not signature.split(":", 1)[0].isdigit():
            return False
        ts_str, sig_b64 = signature.split(":", 1)
        client_ts = int(ts_str)
        if abs(int(time.time()) - client_ts) > ALLOWED_SIG_WINDOW_SECONDS:
            return False  # replay / clock drift > 30s
        sig_bytes = base64.b64decode(sig_b64.replace(" ", "+"))
        try:
            auth_pk = bytes.fromhex(sig_pubkey_hex)
        except ValueError:
            return False
        return _verify_with_key(auth_pk, sig_bytes, preimage_fn(owner_fp, sender_fp, client_ts))
    except Exception:
        return False


# A removal records the SERVER's time plus the signature window, not its own signed time. An accepted request's signed time is never more
# than the window ahead of the server's clock at arrival, so an add that was signed before the removal (by a device whose clock runs ahead of
# the one that removed) is still at or before the recorded value and is refused. The cost is that a re-open right after a removal is refused
# for up to the window.
ALLOWED_SIG_WINDOW_SECONDS = 30

# A clock row only matters while an add could still arrive with a signed time at or before it. A row holds at most server time + the window,
# and an add that it could refuse arrives within the window after that, so a row is dropped once it is older than the keep time below:
# 120 s > 30 s + 30 s + the clock difference the window allows. Rows go so the table does not keep a record of who was removed.
ALLOWED_CLOCK_KEEP_SECONDS = 120


def _allowed_signed_unix(signature: str) -> int:
    """The signed time of an /allowed change. Call only after verify_allowed_change_signature accepted `signature`."""
    return int(signature.split(":", 1)[0])


def _prune_allowed_clock(db: sqlite3.Connection, now_unix: int) -> None:
    db.execute("DELETE FROM allowed_clock WHERE last_remove_unix < ?", (now_unix - ALLOWED_CLOCK_KEEP_SECONDS,))


def _verify_with_key(pubkey_bytes: bytes, sig_bytes: bytes, message: bytes) -> bool:
    """Verify a signature, auto-detecting key type from key size.

    Ed25519: 32-byte public key, 64-byte signature.
    ML-DSA-65: 1952-byte public key, 3309-byte signature (future, requires liboqs).
    """
    try:
        if len(pubkey_bytes) == 32:
            # Ed25519
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pubkey = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
            pubkey.verify(sig_bytes, message)
            return True
        elif len(pubkey_bytes) == 1952:
            # ML-DSA-65 (FIPS 204) — requires liboqs
            try:
                import oqs
                verifier = oqs.Signature("ML-DSA-65")
                return verifier.verify(message, sig_bytes, pubkey_bytes)
            except ImportError:
                return False  # liboqs not installed
        else:
            return False
    except Exception:
        return False


# ── Routes ────────────────────────────────────────────────

# The satellite serves no HTML pages. The legacy dashboard ("/") and chat page ("/chat") were
# removed: the chat page stored private keys in localStorage on whatever origin served it, and
# every proxy door that reached the satellite re-exposed both. Its API is JSON only.


@app.get("/identities")
async def list_identities(
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
    fingerprint: str = "",
):
    """List all registered identities — requires authentication.

    Returns full identity info (signing_pk, encryption_pk) only to authenticated users.
    Requires fingerprint query param + X-Signature header.
    """
    db = get_db()
    try:
        if not fingerprint or not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Authentication required — provide fingerprint and X-Signature")

        rows = db.execute(
            "SELECT fingerprint, COALESCE(name, display_name) as name, signing_pk, encryption_pk, pq_kem_pk, pq_sig_pk, crypto_version, identity_type, registered_at FROM identities"
        ).fetchall()
        return {"identities": [dict(r) for r in rows]}
    finally:
        db.close()


@app.get("/health")
async def health():
    """Health check for Docker/monitoring."""
    db = get_db()
    try:
        identity_count = db.execute("SELECT COUNT(*) FROM identities").fetchone()[0]
        pending_count = db.execute("SELECT COUNT(*) FROM messages WHERE retrieved = 0").fetchone()[0]
        return {
            "status": "online",
            "service": "satellite",
            "version": "0.2.0",
            "mode": SATELLITE_MODE,
            "identities": identity_count,
            "pending_messages": pending_count,
            "timestamp": now_iso(),
        }
    finally:
        db.close()


class BindSyncRequest(BaseModel):
    fingerprint: str
    sig_pubkey: str   # raw ed25519, lowercase hex
    nonce: str        # lowercase hex
    epoch: int
    binding_sig: str  # base64 Ed25519 over tag#2 (identity key)


class MailboxRegisterRequest(BaseModel):
    """Register/rekey a mailbox — spec §4.1 owner_sig pin.

    Stores pubkeys + owner-proof ONLY (I-E / §4.1: no durable user content).
    owner_sig authorizes with the IDENTITY key (same anchor as /bind tag#2)."""
    mailbox_fp: str = Field(..., min_length=64, max_length=64)      # lowercase hex SHA256(x25519||mlkem1024)
    x25519_pk: str = Field(..., min_length=64, max_length=64)        # 32B, lowercase hex
    mlkem1024_pk: str = Field(..., min_length=3136, max_length=3136)  # 1568B, lowercase hex
    owner_identity_fp: str = Field(..., min_length=8, max_length=128)  # full registered identity fingerprint
    epoch: int = Field(..., ge=0)                                    # per-owner monotonic anti-replay
    owner_sig: str = Field(..., description="base64 Ed25519(identity key, 'svrnty-mailbox-reg-v1:{owner_identity_fp}:{mailbox_fp}:{epoch}')")


@app.post("/bind")
async def bind_sig_pubkey_sync(req: BindSyncRequest):
    """gated-A: ingest a sig_pubkey binding propagated from the registration service.

    The satellite does NOT trust the transport — it RE-VERIFIES the tag#2 identity-key
    signature itself against its stored identity public_key (base64). Only a binding
    carrying a valid identity-key signature over
    "svrnty-bind:{hex(sig_pubkey)}:{hex(nonce)}:{epoch}" at the current epoch is
    accepted, so this endpoint is safe even if reachable. Idempotent set of sig_pubkey."""
    import base64
    fp = req.fingerprint
    if not (len(req.sig_pubkey) == 64 and all(c in "0123456789abcdef" for c in req.sig_pubkey)):
        raise HTTPException(status_code=400, detail="sig_pubkey must be 64 lowercase-hex chars")
    if not (all(c in "0123456789abcdef" for c in req.nonce) and len(req.nonce) % 2 == 0):
        raise HTTPException(status_code=400, detail="nonce must be lowercase hex")
    db = get_db()
    try:
        identity = db.execute(
            "SELECT public_key, epoch FROM identities WHERE fingerprint = ?",
            (fp,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Unknown fingerprint")
        current_epoch = identity["epoch"] if ("epoch" in identity.keys() and identity["epoch"] is not None) else 0
        if req.epoch != current_epoch:
            raise HTTPException(status_code=409, detail=f"stale epoch (current={current_epoch})")
        idpk = base64.b64decode(identity["public_key"])  # satellite stores identity key base64
        try:
            sig_bytes = base64.b64decode(req.binding_sig.replace(" ", "+"))
        except Exception:
            raise HTTPException(status_code=400, detail="binding_sig not valid base64")
        # tag#2 preimage (byte-exact with the reference vector + registration _bind_preimage)
        preimage = f"svrnty-bind:{req.sig_pubkey}:{req.nonce}:{req.epoch}".encode()
        if not _verify_with_key(idpk, sig_bytes, preimage):
            raise HTTPException(status_code=403, detail="invalid binding signature")
        # Single-use nonce floor (replay defense). Recorded ONLY after the sig
        # verifies, so a forged/invalid request can never grow bind_nonces (no DoS
        # amplification). A replayed valid bind-tuple reuses (fp, nonce) -> PK
        # collision -> 409. The consume + the sig_pubkey UPDATE ride ONE transaction
        # (the shared db.commit() below): on collision we raise before commit, the
        # finally closes the conn with nothing persisted (fail-closed, no TOCTOU).
        # This is what closes the same-epoch rollback hole — a captured tuple cannot
        # re-set sig_pubkey back to a rotated-out/compromised key.
        try:
            db.execute(
                "INSERT INTO bind_nonces (fingerprint, nonce, epoch) VALUES (?, ?, ?)",
                (fp, req.nonce, req.epoch),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="bind nonce already used (replay rejected)")
        db.execute("UPDATE identities SET sig_pubkey = ? WHERE fingerprint = ?", (req.sig_pubkey, fp))
        db.commit()
        return {"status": "bound", "fingerprint": fp, "epoch": req.epoch}
    finally:
        db.close()


def _norm_pk(v: Optional[str]) -> Optional[str]:
    """Normalize a stored/submitted key field for byte-equality comparison.

    Treats absent (NULL) and empty-string identically as 'absent'. This makes a
    genuine classical identity (NULL pq_kem_pk/pq_sig_pk) re-announcing without
    those keys a no-op, while ADDING a key (NULL-stored -> non-empty-submitted) is
    a real change that must fall through to the rotation signature gate.
    """
    return v if v else None


def _is_noop_reannounce(existing: sqlite3.Row, req: "RegisterRequest") -> bool:
    """True IFF the re-register submits crypto material byte-identical to what is
    stored — an idempotent re-announce, not a key rotation.

    register-403 fix. We compare STORED bytes, never
    the fingerprint: on the existing-identity path the satellite does NOT recompute
    fp == SHA256(keys), and the stored fingerprint is only a 16-char prefix match,
    so trusting it here would be a hijack surface. All crypto-material fields plus
    crypto_version must byte-match:
      - public_key     (== stored signing_pk by construction, see UPDATE/INSERT)
      - encryption_pk
      - pq_kem_pk
      - pq_sig_pk
      - crypto_version (a same-keys / different-version submit is a downgrade-class
                        change — e.g. flip to 'classical' to suppress PQ encap — and
                        must hit the sig gate, not be silently exempted)
    NULL-vs-empty is normalized (see _norm_pk) so 'absent' matches only 'absent',
    closing the NULL->PQ-ADD vector.
    """
    keys = existing.keys()

    def stored(col: str) -> Optional[str]:
        return existing[col] if col in keys else None

    if _norm_pk(req.public_key)    != _norm_pk(stored("public_key")):    return False
    if _norm_pk(req.encryption_pk) != _norm_pk(stored("encryption_pk")): return False
    if _norm_pk(req.pq_kem_pk)     != _norm_pk(stored("pq_kem_pk")):     return False
    if _norm_pk(req.pq_sig_pk)     != _norm_pk(stored("pq_sig_pk")):     return False
    if (req.crypto_version or "classical") != (stored("crypto_version") or "classical"):
        return False
    return True


@app.post("/register")
async def register_identity(req: RegisterRequest):
    """Register a planet's public key with this satellite.

    The satellite only stores public keys — never private keys.
    This establishes the planet's presence in the trust network.
    """
    # Sanitize display_name (H-2: prevent injection)
    req.display_name = sanitize_display_name(req.display_name)

    db = get_db()
    try:
        existing = db.execute(
            "SELECT fingerprint, public_key, encryption_pk, pq_kem_pk, pq_sig_pk, crypto_version "
            "FROM identities WHERE fingerprint = ?",
            (req.fingerprint,)
        ).fetchone()

        if existing:
            # Revocation has PRECEDENCE over both the no-op exemption and rotation:
            # a revoked key can neither rotate NOR refresh its presence (last_seen).
            # (revoked fp + identical keys + no sig -> still 403.)
            revoked = db.execute(
                "SELECT revoked_at FROM revocations WHERE fingerprint = ?",
                (req.fingerprint,)
            ).fetchone()
            if revoked:
                raise HTTPException(
                    status_code=403,
                    detail="Cannot rotate a revoked key"
                )

            # register-403 fix: the client re-registers
            # on every Contacts mount WITHOUT a signature. A re-register of byte-
            # identical key material is an idempotent re-announce, NOT a rotation —
            # exempt it (touch last_seen only; return 409 per the client's
            # res.ok || res.status===409 contract). Without this, every re-announce
            # 403s -> buildPsiSyncOptions returns null -> the PSI /initiate sync loop
            # never restarts -> PSI discovery goes dark for real users. Reserve 403
            # for a genuine key change (rotation / downgrade / PQ-add).
            if _is_noop_reannounce(existing, req):
                db.execute(
                    "UPDATE identities SET last_seen = ? WHERE fingerprint = ?",
                    (now_iso(), req.fingerprint)
                )
                db.commit()
                raise HTTPException(
                    status_code=409,
                    detail="already registered (idempotent re-announce)"
                )

            # Key rotation through /register is disabled: an existing identity's keys are never changed here. No
            # client sends a key change to this endpoint; an identical re-announce is handled above (409). Rotation
            # returns only with a signature bound to the new keys plus a replay guard, in its own reviewed change.
            raise HTTPException(
                status_code=403,
                detail="Key rotation through /register is disabled"
            )
        else:
            # SECURITY (C-1): Verify fingerprint is derived from public keys.
            # Three valid formats:
            #   1. Hybrid:   SHA256(sign + enc + kem + sig) — all 4 PQ keys
            #   2. Classical: SHA256(sign + enc) — bound pair
            #   3. Legacy:    SHA256(sign) — signing key only
            # Some clients truncate (e.g. first 16 chars) — accept prefix match.
            import base64 as _b64
            try:
                pk_bytes = _b64.b64decode(req.public_key)
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid public_key encoding")
            if len(req.fingerprint) < 16:
                raise HTTPException(status_code=400, detail="Fingerprint too short (minimum 16 chars)")

            # Try hybrid fingerprint (4 keys). I-6 (LOCKED): enforce
            # EXACT per-alg pubkey lengths so the raw-concat fp is INJECTIVE (2nd-preimage-safe) —
            # Ed25519 sign=32, X25519 enc=32, ML-KEM-1024 kem=1568, ML-DSA-87 sig=2592. The fp
            # DERIVATION is UNCHANGED; wrong-length ⇒ this branch won't verify.
            verified = False
            if req.encryption_pk and req.pq_kem_pk and req.pq_sig_pk:
                try:
                    enc_b = _b64.b64decode(req.encryption_pk)
                    kem_b = _b64.b64decode(req.pq_kem_pk)
                    sig_b = _b64.b64decode(req.pq_sig_pk)
                    if len(pk_bytes) == 32 and len(enc_b) == 32 and len(kem_b) == 1568 and len(sig_b) == 2592:
                        h = hashlib.sha256()
                        h.update(pk_bytes)
                        h.update(enc_b)
                        h.update(kem_b)
                        h.update(sig_b)
                        if h.hexdigest().startswith(req.fingerprint):
                            verified = True
                except Exception:
                    pass
            # Try classical bound fingerprint (2 keys) — enforce sign=32, enc=32 (injective).
            if not verified and req.encryption_pk:
                try:
                    enc_b = _b64.b64decode(req.encryption_pk)
                    if len(pk_bytes) == 32 and len(enc_b) == 32:
                        h = hashlib.sha256()
                        h.update(pk_bytes)
                        h.update(enc_b)
                        if h.hexdigest().startswith(req.fingerprint):
                            verified = True
                except Exception:
                    pass
            # Try legacy fingerprint (signing key only) — enforce sign=32 (injective).
            if not verified:
                if len(pk_bytes) == 32 and hashlib.sha256(pk_bytes).hexdigest().startswith(req.fingerprint):
                    verified = True

            if not verified:
                raise HTTPException(
                    status_code=400,
                    detail="Fingerprint must equal SHA256 of public keys (hybrid/classical/legacy)"
                )
            db.execute(
                """INSERT INTO identities (fingerprint, public_key, signing_pk, encryption_pk,
                   pq_kem_pk, pq_sig_pk, crypto_version,
                   display_name, name, identity_type, satellite_url, safeword, registered_at, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (req.fingerprint, req.public_key, req.public_key, req.encryption_pk,
                 req.pq_kem_pk, req.pq_sig_pk, req.crypto_version or "classical",
                 req.display_name, req.display_name, req.identity_type,
                 req.satellite_url, req.safeword, now_iso(), now_iso())
            )
            audit(db, "register", req.fingerprint, f"{req.display_name} ({req.identity_type})")

        db.commit()
        return {"status": "registered", "fingerprint": req.fingerprint}
    finally:
        db.close()


@app.post("/mailbox/register")
async def register_mailbox(req: MailboxRegisterRequest):
    """Register (or rekey) a mailbox — spec §4.1 owner_sig pin.

    The relay stores ONLY the mailbox pubkeys + owner-proof epoch (I-E / §4.1: no
    durable user content — never PSI/blinders/allow-block/graph). owner_sig authorizes
    with the IDENTITY key (same trust anchor as /bind tag#2), RE-VERIFIED trustlessly
    here so the endpoint is safe even if reached directly.

    Verify steps (byte-exact to the ML-KEM-1024 conformance vector,
    mailbox_owner_sig_vector_mlkem1024):
      1. recompute mailbox_fp = SHA256(x25519_pk || mlkem1024_pk); 400 if != claimed
         (binds fp<->pubkeys — a client can't claim an fp not derived from its keys)
      2. load identities.public_key (base64) by owner_identity_fp; 404 if unknown
      3. preimage = "svrnty-mailbox-reg-v1:{owner_identity_fp}:{mailbox_fp}:{epoch}"
      4. Ed25519-verify owner_sig against the IDENTITY key; 403 if invalid
      5. anti-replay (refinement): register of an immutable fp->pubkeys
         binding is IDEMPOTENT (mailbox_fp = SHA256(pubkeys) => same fp == same content),
         so keep ONLY a per-MAILBOX epoch floor (never roll back one fp's epoch); one
         owner may hold many mailboxes. The monotonic rollback-guard belongs on the
         MUTABLE ops (rekey / rehydrate / relay-change), NOT this immutable create.
    """
    import base64
    # charset guards (lowercase hex) — model already pins lengths; parity with /bind
    for name, val in (("mailbox_fp", req.mailbox_fp), ("x25519_pk", req.x25519_pk),
                      ("mlkem1024_pk", req.mlkem1024_pk), ("owner_identity_fp", req.owner_identity_fp)):
        if not all(c in "0123456789abcdef" for c in val):
            raise HTTPException(status_code=400, detail=f"{name} must be lowercase hex")
    # 1. recompute + bind fp<->pubkeys (EXACT match; no prefix leniency for mailboxes)
    try:
        x_raw = bytes.fromhex(req.x25519_pk)
        k_raw = bytes.fromhex(req.mlkem1024_pk)
    except ValueError:
        raise HTTPException(status_code=400, detail="pubkeys must be valid hex")
    if len(x_raw) != 32 or len(k_raw) != 1568:
        raise HTTPException(status_code=400, detail="x25519_pk must be 32B, mlkem1024_pk 1568B")
    if hashlib.sha256(x_raw + k_raw).hexdigest() != req.mailbox_fp:
        raise HTTPException(status_code=400, detail="mailbox_fp != SHA256(x25519_pk||mlkem1024_pk)")

    db = get_db()
    try:
        # 2. load the owning identity's key (EXACT fp: full fp, not the C-1 prefix)
        identity = db.execute(
            "SELECT public_key FROM identities WHERE fingerprint = ?",
            (req.owner_identity_fp,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Unknown owner_identity_fp")
        # revoked identities cannot register mailboxes (parity with verify_request_signature)
        revoked = db.execute(
            "SELECT revoked_at FROM revocations WHERE fingerprint = ?",
            (req.owner_identity_fp,)
        ).fetchone()
        if revoked:
            raise HTTPException(status_code=403, detail="owner identity is revoked")
        # 3-4. verify owner_sig with the IDENTITY key (base64), exactly like /bind tag#2
        try:
            idpk = base64.b64decode(identity["public_key"])
            sig_bytes = base64.b64decode(req.owner_sig.replace(" ", "+"))
        except Exception:
            raise HTTPException(status_code=400, detail="owner_sig not valid base64")
        preimage = f"svrnty-mailbox-reg-v1:{req.owner_identity_fp}:{req.mailbox_fp}:{req.epoch}".encode()
        if not _verify_with_key(idpk, sig_bytes, preimage):
            raise HTTPException(status_code=403, detail="invalid owner_sig")
        # 5. Anti-replay (refinement): REGISTER of an immutable fp->pubkeys
        #    binding is IDEMPOTENT — mailbox_fp = SHA256(pubkeys), so same fp == same content —
        #    hence replaying a register is HARMLESS, epoch may be 0, and one owner may hold
        #    MANY mailboxes (each fp registers independently, no per-owner gate). The monotonic
        #    counter that blocks rollback BELONGS ON THE MUTABLE OPS (rekey / rehydrate /
        #    relay-change / metadata-update) — separate signed preimages, NOT this immutable
        #    create. Here we keep only a per-MAILBOX epoch floor (never roll back one fp's epoch).
        existing = db.execute(
            "SELECT epoch FROM mailboxes WHERE mailbox_fp = ?",
            (req.mailbox_fp,)
        ).fetchone()
        if existing:
            stored_epoch = max(existing["epoch"], req.epoch)
            db.execute(
                """UPDATE mailboxes SET x25519_pk = ?, mlkem1024_pk = ?, owner_identity_fp = ?,
                   epoch = ?, updated_at = ? WHERE mailbox_fp = ?""",
                (req.x25519_pk, req.mlkem1024_pk, req.owner_identity_fp, stored_epoch,
                 now_iso(), req.mailbox_fp)
            )
        else:
            stored_epoch = req.epoch
            db.execute(
                """INSERT INTO mailboxes (mailbox_fp, x25519_pk, mlkem1024_pk,
                   owner_identity_fp, epoch, registered_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (req.mailbox_fp, req.x25519_pk, req.mlkem1024_pk, req.owner_identity_fp,
                 req.epoch, now_iso(), now_iso())
            )
        audit(db, "mailbox_register", req.owner_identity_fp,
              f"mailbox_fp={req.mailbox_fp[:16]}… epoch={stored_epoch}")
        db.commit()
        return {"status": "registered", "mailbox_fp": req.mailbox_fp, "epoch": stored_epoch}
    finally:
        db.close()


@app.get("/mailbox/{mailbox_fp}")
async def get_mailbox(mailbox_fp: str):
    """Return a mailbox's public keys so a sender can PQ-seal to it (spec §4.1).

    Returns ONLY pubkeys + epoch — NEVER owner_identity_fp (I-B / §4.5: the registry
    must not let a caller or the relay map mailbox->identity for routing) and never
    any user content. Unknown fp -> uniform 404."""
    if not (len(mailbox_fp) == 64 and all(c in "0123456789abcdef" for c in mailbox_fp)):
        raise HTTPException(status_code=400, detail="mailbox_fp must be 64 lowercase-hex chars")
    db = get_db()
    try:
        row = db.execute(
            "SELECT mailbox_fp, x25519_pk, mlkem1024_pk, epoch FROM mailboxes WHERE mailbox_fp = ?",
            (mailbox_fp,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Unknown mailbox")
        return {
            "mailbox_fp": row["mailbox_fp"],
            "x25519_pk": row["x25519_pk"],
            "mlkem1024_pk": row["mlkem1024_pk"],
            "epoch": row["epoch"],
        }
    finally:
        db.close()


@app.post("/revoke")
async def revoke_key(req: RevokeRequest):
    """Revoke a key permanently. Must be signed by the key being revoked.

    Once revoked, the key cannot authenticate, send messages, or be rotated.
    Revocation is permanent and cannot be undone. This is the sovereignty guarantee:
    only the key holder can revoke their own key.
    """
    db = get_db()
    try:
        # Check key exists
        identity = db.execute(
            "SELECT fingerprint FROM identities WHERE fingerprint = ?",
            (req.fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not found")

        # Check not already revoked
        existing_revocation = db.execute(
            "SELECT revoked_at FROM revocations WHERE fingerprint = ?",
            (req.fingerprint,)
        ).fetchone()
        if existing_revocation:
            raise HTTPException(status_code=409, detail="Key already revoked")

        # Verify signature (proves caller holds the private key)
        if not verify_request_signature(req.fingerprint, req.signature, db):
            raise HTTPException(
                status_code=403,
                detail="Invalid signature — prove you own the key to revoke it"
            )

        # Insert revocation record (permanent, append-only)
        db.execute(
            """INSERT INTO revocations
               (fingerprint, revoked_at, successor, reason, signed_by, signature)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (req.fingerprint, now_iso(), req.successor, req.reason,
             req.fingerprint, req.signature)
        )
        audit(db, "key_revocation", req.fingerprint,
              f"reason={req.reason}, successor={req.successor}")
        db.commit()
        return {
            "status": "revoked",
            "fingerprint": req.fingerprint,
            "reason": req.reason,
            "revoked_at": now_iso(),
        }
    finally:
        db.close()


@app.get("/revocation/{fingerprint}")
async def check_revocation(fingerprint: str):
    """Check if a fingerprint has been revoked. Unauthenticated (public info).

    Returns revocation details if revoked, 404 if not revoked.
    This endpoint is intentionally public — revocation status is not secret.
    """
    db = get_db()
    try:
        row = db.execute(
            "SELECT revoked_at, reason, successor FROM revocations WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Not revoked")
        return {
            "revoked": True,
            "fingerprint": fingerprint,
            "revoked_at": row["revoked_at"],
            "reason": row["reason"],
            "successor": row["successor"],
        }
    finally:
        db.close()


@app.get("/rotation-log/{fingerprint}")
async def get_rotation_log(fingerprint: str):
    """Get the rotation history for a fingerprint. Unauthenticated (public info).

    Returns the append-only log of key rotations. This is the per-identity
    certificate transparency log — each rotation references its predecessor.
    """
    db = get_db()
    try:
        rows = db.execute(
            """SELECT old_fingerprint, new_fingerprint, reason, created_at
               FROM rotation_log
               WHERE old_fingerprint = ? OR new_fingerprint = ?
               ORDER BY created_at ASC""",
            (fingerprint, fingerprint)
        ).fetchall()
        return {
            "fingerprint": fingerprint,
            "rotations": [
                {
                    "old_fingerprint": r["old_fingerprint"],
                    "new_fingerprint": r["new_fingerprint"],
                    "reason": r["reason"],
                    "timestamp": r["created_at"],
                }
                for r in rows
            ],
        }
    finally:
        db.close()


@app.get("/export/{fingerprint}")
async def export_satellite(fingerprint: str, x_signature: Optional[str] = Header(None, alias="X-Signature")):
    """Generate a personalized satellite Docker package for self-hosting.

    Returns a zip containing docker-compose.yml, Caddyfile, config.json, and README.
    The tree is contained in the seed.
    Requires signature auth — prove you own this identity before downloading.
    """
    from fastapi.responses import StreamingResponse
    import io, zipfile, json as json_mod, secrets

    db = get_db()
    try:
        # SECURITY (C-2): Require signature auth — /export includes full source code.
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Prove you own this identity")

        identity = db.execute(
            "SELECT fingerprint, display_name, name, satellite_url FROM identities WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Unknown fingerprint")

        config = {
            "name": identity["name"] or identity["display_name"] or fingerprint[:8],
            "fingerprint": fingerprint,
            "url": identity["satellite_url"] or "",
        }

        # Read source files for the self-host package
        import pathlib
        src_dir = pathlib.Path(__file__).parent
        satellite_src = (src_dir / "satellite.py").read_text()
        crypto_src = (src_dir / "crypto_utils.py").read_text()
        registration_src = (src_dir / "registration.py").read_text()

        # Auto-provision a strong admin key so `docker compose up` works out-of-the-box —
        # the satellite lifespan FAIL-CLOSES without SATELLITE_ADMIN_KEY (>=20 chars).
        # Written to .env in the package (compose auto-loads it); gates cleanup endpoints.
        gen_admin_key = secrets.token_urlsafe(24)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            # Relay source — EVERY module satellite.py imports at module scope MUST be bundled:
            # mailbox_envelope + satellite_keys are REQUIRED (omitting them = ModuleNotFound on
            # startup — the pre-existing break that made self-host never run) + crypto_utils
            # (client kit) + registration. The satellite serves no HTML pages, so none are bundled.
            # Read the REAL tracked files — no heredoc copies that silently drift.
            zf.writestr('satellite.py', satellite_src)
            zf.writestr('mailbox_envelope.py', (src_dir / "mailbox_envelope.py").read_text())
            zf.writestr('satellite_keys.py', (src_dir / "satellite_keys.py").read_text())
            zf.writestr('crypto_utils.py', crypto_src)
            zf.writestr('registration.py', registration_src)
            # registration UI (COPY'd by Dockerfile.registration)
            zf.writestr('profile.html', (src_dir / "profile.html").read_text())
            zf.writestr('about.html', (src_dir / "about.html").read_text())

            # The REAL hardened self-host compose (read_only + cap_drop ALL + no-new-privileges
            # + tmpfs + persistent volume + admin-key wiring). Bundled verbatim from the tracked
            # file → hardened by construction, drift-proof (no heredoc mirror to diverge).
            zf.writestr('docker-compose.yml', (src_dir / "self-host" / "docker-compose.yml").read_text())
            # .env — holds the auto-generated admin key (docker compose auto-loads it).
            # Keep private (gates cleanup endpoints); the relay will NOT start without it.
            zf.writestr('.env', f"""# svrnty self-host secrets — keep private, do NOT commit
SATELLITE_ADMIN_KEY={gen_admin_key}
# Optional: set to your frontend origin(s) if you are NOT using the svrnty.is client
# CORS_ORIGINS=https://your-domain.example
""")
            # The REAL converged keystone Dockerfile (liboqs/ML-KEM-1024 multi-stage, non-root,
            # chown /data, --no-access-log) + the REAL registration Dockerfile. Bundled verbatim
            # from the tracked files → crypto-full + hardened by construction, drift-proof. The
            # self-hoster compiles liboqs from source on `docker compose build` (I-C: zero
            # dependency on a svrnty registry — the tree is contained in the seed).
            zf.writestr('Dockerfile.satellite', (src_dir / "Dockerfile").read_text())
            zf.writestr('Dockerfile.registration', (src_dir / "Dockerfile.registration").read_text())
            # config.json
            zf.writestr('config.json', json_mod.dumps({
                "identity": config,
                "crypto": {"version": "hybrid-v1", "key_exchange": "X25519+ML-KEM-1024"},
                "relay": {"max_message_size": 65536, "enforce_encryption": True, "mode": "full"}
            }, indent=2))
            # README
            zf.writestr('README.md', f"""# Your svrnty Satellite — {config['name']}

Fingerprint: `{config['fingerprint']}`

## Quick Start

```bash
docker compose up -d
curl http://localhost:8100/health
```

Your satellite runs in **full mode** — contact sharing AND messaging.
Your trust graph lives on your phone/planet — the satellite is a dumb relay.

## Your admin key
A unique `SATELLITE_ADMIN_KEY` was generated for you in `.env` (docker compose loads
it automatically). Keep `.env` private — it gates the maintenance/cleanup endpoints,
and **your relay will not start without it**.

## The tree is contained in the seed.
Your identity lives in your .svrnty file, not on any server.
""")

            # Snapshot: allowed senders list
            allowed = db.execute("""
                SELECT sender_fingerprint, added_at
                FROM allowed_senders WHERE owner_fingerprint = ?
                ORDER BY sender_fingerprint
            """, (fingerprint,)).fetchall()

            audit_rows = db.execute(
                "SELECT event, details, timestamp FROM audit_log WHERE fingerprint = ? ORDER BY id",
                (fingerprint,)
            ).fetchall()
            audit_hash = _audit_chain_hash(audit_rows)

            snapshot = {
                "version": 3, "type": "satellite_export", "fingerprint": fingerprint,
                "generated_at": now_iso(),
                "allowed_senders": [{"fingerprint": a["sender_fingerprint"], "added_at": a["added_at"]} for a in allowed],
                "audit_chain_hash": audit_hash, "audit_entry_count": len(audit_rows),
                "satellite_url": config.get("url"),
            }
            zf.writestr('snapshot.json', json_mod.dumps(snapshot, indent=2, sort_keys=True))

        buf.seek(0)
        return StreamingResponse(
            buf,
            media_type="application/zip",
            headers={"Content-Disposition": f"attachment; filename={config['name']}_satellite.zip"}
        )
    finally:
        db.close()


@app.get("/qr/{fingerprint}")
async def generate_qr(fingerprint: str, size: int = 10):
    """Generate a QR code PNG for a fingerprint.

    The QR encodes the fingerprint string — scan to add someone as a contact.
    Size parameter controls box size (1-20, default 10).
    """
    from fastapi.responses import Response
    import io

    try:
        import qrcode
    except ImportError:
        raise HTTPException(status_code=500, detail="QR code library not installed")

    size = max(1, min(20, size))

    db = get_db()
    try:
        identity = db.execute(
            "SELECT fingerprint, COALESCE(name, display_name) as name FROM identities WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not registered")

        # QR encodes: svrnty:<fingerprint>
        qr_data = f"svrnty:{fingerprint}"

        qr = qrcode.QRCode(version=1, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=size, border=4)
        qr.add_data(qr_data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        buf.seek(0)

        name = identity["name"] or fingerprint[:8]
        return Response(
            content=buf.getvalue(),
            media_type="image/png",
            headers={"Content-Disposition": f'inline; filename="{name}_qr.png"'}
        )
    finally:
        db.close()


@app.get("/vcard/{fingerprint}")
async def generate_vcard(fingerprint: str):
    """Generate a vCard (.vcf) for an identity.

    Contains the name and fingerprint as a note. Contact cards (phone, email)
    are encrypted per-recipient, so vCard contains only public identity info.
    """
    from fastapi.responses import Response

    db = get_db()
    try:
        identity = db.execute(
            "SELECT fingerprint, COALESCE(name, display_name) as name, registered_at FROM identities WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not registered")

        name = identity["name"] or fingerprint[:16]
        # Standard vCard 3.0 format
        vcard = f"""BEGIN:VCARD
VERSION:3.0
FN:{name}
NOTE:svrnty fingerprint: {fingerprint}
URL:https://svrnty.is/u/{fingerprint[:16]}
END:VCARD"""

        return Response(
            content=vcard,
            media_type="text/vcard",
            headers={"Content-Disposition": f'attachment; filename="{name}.vcf"'}
        )
    finally:
        db.close()


# /update-route REMOVED — §7.4, svrnty launch 2026-09-12.
# It signed {fp|url|ts|nonce} but NEVER enforced the ts/nonce → a captured relocation REPLAYS to
# re-point an identity's relay = delivery HIJACK ("the sig is real; the replay guard is fiction").
# VESTIGIAL: no production caller — the client uses ONE configured relay (resolveRelayBase, single-
# relay-per-user, "NOT federation"); identities.satellite_url (what this wrote) is
# never read by client routing; migration = sovereign-rehydrate (the book re-derives on the relay
# YOU run). Removed by construction — no counter to get wrong, no attack surface.


# ── Allowed Senders (Bouncer List) ────────────────────────
#
# The phone/planet manages the trust graph. It pushes a whitelist
# of allowed senders to the satellite. The satellite enforces it
# for message delivery and PSI.

@app.post("/allowed/{owner_fingerprint}")
async def add_allowed_sender(owner_fingerprint: str, req: AllowedSenderRequest):
    """Add a sender to the allowed list. Auth: Ed25519 sig from owner's key."""
    db = get_db()
    try:
        if not verify_allowed_change_signature(owner_fingerprint, req.sender_fingerprint, req.signature, db, _allowed_add_preimage):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        if owner_fingerprint == req.sender_fingerprint:
            raise HTTPException(status_code=400, detail="Cannot add yourself to allowed list")

        # An agent's list says who may /send to it, and it needs one. A person's list would be who they trust: kept only where
        # the operator turned discovery on, whichever road the request came by. The type is what the owner registered as.
        if not trust_routes_on():
            owner = db.execute("SELECT identity_type FROM identities WHERE fingerprint = ?", (owner_fingerprint,)).fetchone()
            if owner is None or owner["identity_type"] != "agent":
                raise HTTPException(status_code=403, detail=TRUST_ROUTES_OFF)

        # Check the order and apply in one transaction: an add signed at or before the last removal of this pair is refused.
        db.execute("BEGIN IMMEDIATE")
        _prune_allowed_clock(db, int(time.time()))
        last = db.execute(
            "SELECT last_remove_unix FROM allowed_clock WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
            (owner_fingerprint, req.sender_fingerprint)
        ).fetchone()
        if last is not None and _allowed_signed_unix(req.signature) <= last["last_remove_unix"]:
            db.commit()
            return JSONResponse(status_code=409, content={"status": "superseded", "sender_fingerprint": req.sender_fingerprint})

        now = now_iso()
        try:
            db.execute(
                "INSERT INTO allowed_senders (owner_fingerprint, sender_fingerprint, added_at) VALUES (?, ?, ?)",
                (owner_fingerprint, req.sender_fingerprint, now)
            )
        except sqlite3.IntegrityError:
            db.commit()
            return {"status": "already_allowed", "sender_fingerprint": req.sender_fingerprint}

        audit(db, "allowed_added", owner_fingerprint)   # audit: never who (the audit log is kept forever)

        # Check for mutual add — if the other person already added us, notify both
        mutual = db.execute(
            "SELECT 1 FROM allowed_senders WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
            (req.sender_fingerprint, owner_fingerprint)
        ).fetchone()

        is_mutual = False
        if mutual:
            is_mutual = True
            # Notify both parties that the connection is mutual
            owner_name = _get_display_name(db, owner_fingerprint)
            sender_name = _get_display_name(db, req.sender_fingerprint)

            for recipient, other_name in [
                (owner_fingerprint, sender_name),
                (req.sender_fingerprint, owner_name),
            ]:
                notification = json.dumps({
                    "type": "mutual_contact",
                    "partner": owner_fingerprint if recipient == req.sender_fingerprint else req.sender_fingerprint,
                    "partner_name": other_name,
                    "message": f"Mutual connection established with {other_name}",
                    "at": now,
                })
                db.execute(
                    "INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                    (recipient, "satellite:system", notification, now)
                )
            audit(db, "mutual_contact", owner_fingerprint)   # audit: never who

        db.commit()
        return {
            "status": "allowed",
            "sender_fingerprint": req.sender_fingerprint,
            "added_at": now,
            "mutual": is_mutual,
        }
    finally:
        db.close()


@app.delete("/allowed/{owner_fingerprint}/{sender_fingerprint}")
async def remove_allowed_sender(
    owner_fingerprint: str,
    sender_fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Remove a sender from the allowed list. Auth: Ed25519 sig from owner's key."""
    db = get_db()
    try:
        if not verify_allowed_change_signature(owner_fingerprint, sender_fingerprint, x_signature, db, _allowed_remove_preimage):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        # A removal always applies. It records the server time plus the signature window (the latest one kept) even when there is no row, so an
        # add that was signed before it and arrives later is refused, whatever the clocks of the owner's devices say.
        db.execute("BEGIN IMMEDIATE")
        now_unix = int(time.time())
        _prune_allowed_clock(db, now_unix)
        db.execute(
            "INSERT INTO allowed_clock (owner_fingerprint, sender_fingerprint, last_remove_unix) VALUES (?, ?, ?) "
            "ON CONFLICT(owner_fingerprint, sender_fingerprint) DO UPDATE SET "
            "last_remove_unix = MAX(last_remove_unix, excluded.last_remove_unix)",
            (owner_fingerprint, sender_fingerprint, now_unix + ALLOWED_SIG_WINDOW_SECONDS)
        )
        result = db.execute(
            "DELETE FROM allowed_senders WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
            (owner_fingerprint, sender_fingerprint)
        )
        if result.rowcount == 0:
            db.commit()
            raise HTTPException(status_code=404, detail="Sender not in allowed list")

        audit(db, "allowed_removed", owner_fingerprint)   # audit: a Block or removal must not leave a line naming the person
        db.commit()
        return {"status": "removed", "sender_fingerprint": sender_fingerprint}
    finally:
        db.close()


@app.get("/allowed/{owner_fingerprint}")
async def list_allowed_senders(
    owner_fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """List allowed senders for an identity. Returns fingerprints only (no metadata).
    Auth: Ed25519 sig from owner's key."""
    db = get_db()
    try:
        if not verify_request_signature(owner_fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        rows = db.execute(
            "SELECT sender_fingerprint FROM allowed_senders WHERE owner_fingerprint = ? ORDER BY sender_fingerprint",
            (owner_fingerprint,)
        ).fetchall()

        return {
            "owner_fingerprint": owner_fingerprint,
            "allowed": [r["sender_fingerprint"] for r in rows],
            "count": len(rows),
        }
    finally:
        db.close()


@app.get("/allowed/{fingerprint}/inbound", dependencies=[Depends(require_trust_routes)])
async def list_inbound_adds(
    fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Who has added me to their allowed list? Returns fingerprints + names.

    This lets a user discover pending contact requests — people who added
    them but whom they haven't added back yet. Auth: Ed25519 sig from owner's key.
    """
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        # Find everyone who has me in their allowed_senders list
        rows = db.execute(
            """SELECT a.owner_fingerprint, a.added_at,
                      COALESCE(i.name, i.display_name) as name,
                      i.identity_type
               FROM allowed_senders a
               LEFT JOIN identities i ON i.fingerprint = a.owner_fingerprint
               WHERE a.sender_fingerprint = ?
               ORDER BY a.added_at DESC""",
            (fingerprint,)
        ).fetchall()

        # Check which ones I've added back (mutual)
        my_allowed = set(
            r["sender_fingerprint"] for r in db.execute(
                "SELECT sender_fingerprint FROM allowed_senders WHERE owner_fingerprint = ?",
                (fingerprint,)
            ).fetchall()
        )

        inbound = []
        for r in rows:
            inbound.append({
                "fingerprint": r["owner_fingerprint"],
                "name": r["name"] or r["owner_fingerprint"][:8],
                "identity_type": r["identity_type"] or "human",
                "added_at": r["added_at"],
                "mutual": r["owner_fingerprint"] in my_allowed,
            })

        return {
            "fingerprint": fingerprint,
            "inbound": inbound,
            "pending": [i for i in inbound if not i["mutual"]],
            "mutual_count": sum(1 for i in inbound if i["mutual"]),
        }
    finally:
        db.close()


# ── Sovereign Trust-Rendezvous (Track C, Charter §8.5) ─────
# Blind relay backing the sovereign trust-edge listener
# (src/lib/trust/trust-rendezvous.ts, PR#130). deposit/poll implement the client's TrustRelay
# interface. UNAUTHED BY DESIGN: the capability IS knowing the rendezvous tag R (HKDF over the
# two VERIFY'd peers' X25519 DH secret — the relay cannot compute it), and every beacon is
# Ed25519-signed + PQ-hybrid-sealed to the recipient's mailbox. Adding an auth layer would leak
# who deposits/polls at R and defeat §8.5 sovereignty (the relay must never learn who trusts
# whom). Security = R-secrecy + sealed blobs + bounds (size cap + per-R ring cap + rate-limit).
# The relay stays blind: it never parses the sealed blob, stores no identity/sender/graph, and
# cannot be enumerated (poll requires the exact R).


class RendezvousDepositRequest(BaseModel):
    """Append a signed+sealed trust beacon at rendezvous tag R (Track C)."""
    r: str = Field(..., min_length=43, max_length=64)                  # base64 of the 32B R tag
    blob: str = Field(..., min_length=1, max_length=MAX_MESSAGE_SIZE)  # opaque sealed beacon envelope


class RendezvousPollRequest(BaseModel):
    """Poll all sealed beacons at rendezvous tag R — exact match, no enumerate (Track C)."""
    r: str = Field(..., min_length=43, max_length=64)


def _decode_rendezvous_tag(r: str) -> Optional[bytes]:
    """Return the 32 raw bytes of a base64 rendezvous tag R, or None if it is not a valid 32-byte
    tag. Accepts standard and url-safe base64, padded or not — the relay only needs to confirm R
    is a real 32B tag (this constrains the key space so the endpoint can't be abused as an
    arbitrary-key blob store) and then uses the string verbatim as the DB key."""
    import base64
    s = r.strip()
    padded = s + "=" * (-len(s) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded)
        except Exception:
            continue
        if len(raw) == 32:
            return raw
    return None


@app.post("/trust/rendezvous/deposit", dependencies=[Depends(require_full_mode)])
async def rendezvous_deposit(req: RendezvousDepositRequest):
    """Append a sealed trust-beacon blob at rendezvous tag R. Idempotent on exact bytes
    (retry / migration-rehydrate no-op); per-R ring-buffer evicts the oldest past the cap so the
    newest beacon is never dropped. Blind: no identity resolved, no audit of R (no R<->IP map)."""
    if _decode_rendezvous_tag(req.r) is None:
        raise HTTPException(status_code=400, detail="r must be base64 of a 32-byte rendezvous tag")
    blob_hash = hashlib.sha256(req.blob.encode("utf-8")).hexdigest()
    db = get_db()
    try:
        # Clean expired blobs first (opportunistic sweep-on-deposit) — the PRIMARY storage bound
        # for this unauthed endpoint. Blindness => GC by deposit wall-clock, not
        # by the beacon's sealed epoch. Mirrors the PSI-session TTL sweep pattern.
        cutoff = datetime.now(timezone.utc).timestamp() - RENDEZVOUS_TTL_SECONDS
        cutoff_iso = datetime.fromtimestamp(cutoff, timezone.utc).isoformat()
        db.execute("DELETE FROM rendezvous WHERE deposited_at < ?", (cutoff_iso,))
        cur = db.execute(
            "INSERT OR IGNORE INTO rendezvous (r_tag, blob, blob_hash, deposited_at) VALUES (?, ?, ?, ?)",
            (req.r, req.blob, blob_hash, now_iso()),
        )
        if cur.rowcount > 0:
            count = db.execute(
                "SELECT COUNT(*) FROM rendezvous WHERE r_tag = ?", (req.r,)
            ).fetchone()[0]
            if count > MAX_BLOBS_PER_RENDEZVOUS:
                db.execute(
                    "DELETE FROM rendezvous WHERE id IN ("
                    " SELECT id FROM rendezvous WHERE r_tag = ? ORDER BY id ASC LIMIT ?)",
                    (req.r, count - MAX_BLOBS_PER_RENDEZVOUS),
                )
        db.commit()
        return {"deposited": True}
    finally:
        db.close()


@app.post("/trust/rendezvous/poll", dependencies=[Depends(require_full_mode)])
async def rendezvous_poll(req: RendezvousPollRequest):
    """Return all sealed beacon blobs currently at rendezvous tag R (base64). The client opens
    each (wrong-recipient->null is the collision filter) and verifies the depositor's sig."""
    if _decode_rendezvous_tag(req.r) is None:
        raise HTTPException(status_code=400, detail="r must be base64 of a 32-byte rendezvous tag")
    db = get_db()
    try:
        rows = db.execute(
            "SELECT blob FROM rendezvous WHERE r_tag = ? ORDER BY id ASC LIMIT ?",
            (req.r, MAX_BLOBS_PER_RENDEZVOUS),
        ).fetchall()
        return {"blobs": [row["blob"] for row in rows]}
    finally:
        db.close()


# ── Onion blind-router (K0 outer-peel / K1 route) ─────────
# The satellite is the RECIPIENT of the OUTER shell: it peels it with its OWN routing keypair
# (satellite_keys.py) → learns only {route_id, fp-stripped inner} → deposits the still-device-sealed
# `inner` under the K1-blinded rotating route_id. It CANNOT read `inner` (sealed to the recipient
# DEVICE) and stores NO recipient identity (K0-1 strip enforced on the peel output). Peel byte-exact
# to onion-envelope.ts / mailbox-envelope.ts; verified 3 ways. Full mode only.

class OnionPackage(BaseModel):
    """The OUTER onion shell = a MailboxEnvelopePackage sealed to the SATELLITE's routing key.
    Basic shape/size bounds only; peel_onion is hostile-input-safe and performs the real gate."""
    v: int
    alg: str = Field(..., max_length=64)
    mailbox_fp: str = Field(..., min_length=64, max_length=64)
    epk: str = Field(..., min_length=1, max_length=128)        # b64(32B) ≈ 44
    kem_ct: str = Field(..., min_length=1, max_length=4096)    # b64(1568B) ≈ 2092
    nonce: str = Field(..., min_length=1, max_length=64)       # b64(12B) ≈ 16
    ct: str = Field(..., min_length=1, max_length=MAX_MESSAGE_SIZE)


def _valid_route_id(route_id: str) -> bool:
    """K1 route_id = HKDF(rk,'svrnty-route-id-v1')[:16] as hex → exactly 32 lowercase-hex chars
    (route-ratchet.ts:63/104)."""
    return len(route_id) == 32 and all(c in "0123456789abcdef" for c in route_id)


@app.get("/satellite/key", dependencies=[Depends(require_full_mode)])
async def satellite_key():
    """Serve the satellite's OWN routing PUBLIC keys so a client can seal the K0 OUTER shell to it
    (sealOnion). Public info only — the secret half never leaves the box. mailbox_fp binds the pair."""
    _, pub, fp = load_satellite_keypair(SATELLITE_KEY_PATH)
    return {"alg": MAILBOX_ENV_ALG, "x25519_pk": pub["x25519_pk"],
            "mlkem1024_pk": pub["mlkem1024_pk"], "mailbox_fp": fp}


@app.post("/onion", dependencies=[Depends(require_full_mode)])
async def onion_deposit(pkg: OnionPackage):
    """PEEL an OUTER onion shell → deposit the device-sealed `inner` into its route_id bucket.

    A peel failure returns a UNIFORM 400 — no oracle on why (wrong-key / tamper / malformed all
    collapse to None inside peel_onion). Idempotent on exact re-deposit (retry no-op); per-route
    ring-buffer evicts the oldest past the cap so the newest is never dropped; TTL-GC bounds total
    growth. Deliberately UN-audited: a route_id↔time(↔IP) trail would defeat K0/K1 blindness."""
    sat_sec, _, sat_fp = load_satellite_keypair(SATELLITE_KEY_PATH)
    peeled = peel_onion(pkg.model_dump(), sat_sec, sat_fp)
    if peeled is None:
        raise HTTPException(status_code=400, detail="invalid onion envelope")
    route_id = peeled["route"]
    if not _valid_route_id(route_id):
        # bounds the key space (like rendezvous requires a 32B R) so the router can't be abused as an
        # arbitrary-key blob store. A well-formed onion always carries a 32-hex K1 route_id.
        raise HTTPException(status_code=400, detail="invalid route_id")
    inner_json = json.dumps(peeled["inner"], separators=(",", ":"), sort_keys=True)
    inner_hash = hashlib.sha256(inner_json.encode("utf-8")).hexdigest()
    db = get_db()
    try:
        cutoff = datetime.now(timezone.utc).timestamp() - ONION_TTL_SECONDS
        cutoff_iso = datetime.fromtimestamp(cutoff, timezone.utc).isoformat()
        db.execute("DELETE FROM route_buckets WHERE deposited_at < ?", (cutoff_iso,))
        cur = db.execute(
            "INSERT OR IGNORE INTO route_buckets (route_id, inner_json, inner_hash, deposited_at) "
            "VALUES (?, ?, ?, ?)",
            (route_id, inner_json, inner_hash, now_iso()),
        )
        if cur.rowcount > 0:
            count = db.execute(
                "SELECT COUNT(*) FROM route_buckets WHERE route_id = ?", (route_id,)
            ).fetchone()[0]
            if count > MAX_ONION_PER_ROUTE:
                db.execute(
                    "DELETE FROM route_buckets WHERE id IN ("
                    " SELECT id FROM route_buckets WHERE route_id = ? ORDER BY id ASC LIMIT ?)",
                    (route_id, count - MAX_ONION_PER_ROUTE),
                )
        db.commit()
        return {"deposited": True}
    finally:
        db.close()


@app.get("/route/{route_id}", dependencies=[Depends(require_full_mode)])
async def route_poll(route_id: str):
    """Return all device-sealed inner packages currently at a K1 route_id (opaque). The recipient
    polls its OWN rotating route_id and opens each inner with its device key (openOnionInner) — a
    wrong/other inner won't open. Exact-match only — no enumerate."""
    if not _valid_route_id(route_id):
        raise HTTPException(status_code=400, detail="route_id must be 32 lowercase-hex chars")
    db = get_db()
    try:
        rows = db.execute(
            "SELECT inner_json FROM route_buckets WHERE route_id = ? ORDER BY id ASC LIMIT ?",
            (route_id, MAX_ONION_PER_ROUTE),
        ).fetchall()
        return {"inners": [json.loads(row["inner_json"]) for row in rows]}
    finally:
        db.close()


# ── Messaging ─────────────────────────────────────────────

# A cut person's resync fails like an offline contact: after the sender's OWN checks (signature,
# per-identity rate, plaintext), every /send gets this one reply, whether it was delivered, blocked, removed, sent to an
# unknown recipient or to a full queue. No message id, no pending count (that count told every allowed sender when the
# recipient was online).
SEND_ACK = {"status": "queued"}
SEND_SINK_TTL_SECONDS = 3600   # undelivered bodies are kept only to cost the same as a deposit; nobody reads them
SENDER_HOURLY_BYTES_BUDGET = 64 * 1024 * 1024   # shared per-sender budget across messages + send_sink inside the sink TTL window
GLOBAL_SEND_SINK_BYTES_CAP = 256 * 1024 * 1024  # global floor cap on send_sink, purged oldest-first


def _send_deliverable(db: sqlite3.Connection, sender: str, recipient: str, blob_bytes: int) -> bool:
    """Whether this /send may reach the recipient's queue. All five reads run on EVERY call, in this order, so a cut
    sender costs the same work as an allowed one (no early return that a stopwatch could see).
    The queue is bounded by pending BYTES (MAILBOX_BYTES_CAP) and by this sender's pending bytes in it
    (SENDER_BYTES_SHARE), never by a message count. Over either, the send sinks like any other undeliverable one."""
    registered = db.execute("SELECT 1 FROM identities WHERE fingerprint = ?", (recipient,)).fetchone() is not None
    blocked = is_blocked(db, sender, recipient)
    allowed = db.execute("SELECT 1 FROM allowed_senders WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
                         (recipient, sender)).fetchone() is not None
    held = db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM messages"
                      " WHERE recipient = ? AND retrieved = 0", (recipient,)).fetchone()[0]
    from_sender = db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM messages"
                             " WHERE recipient = ? AND retrieved = 0 AND sender_fingerprint = ?", (recipient, sender)).fetchone()[0]
    fits = held + blob_bytes <= MAILBOX_BYTES_CAP and from_sender + blob_bytes <= SENDER_BYTES_SHARE
    return registered and not blocked and allowed and fits


def _check_sender_hourly_budget(db: sqlite3.Connection, sender_fingerprint: str, incoming_bytes: int, now: datetime) -> bool:
    """One shared per-sender byte budget across delivered AND sunk rows inside the sink-TTL window, so the
    sink can never be used to multiply what a sender may push through the satellite. Same answer whatever
    the recipient: this is the sender's own budget."""
    cutoff = (now - timedelta(seconds=SEND_SINK_TTL_SECONDS)).isoformat()
    used = db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM messages"
                      " WHERE sender_fingerprint = ? AND created_at >= ?", (sender_fingerprint, cutoff)).fetchone()[0]
    used += db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM send_sink"
                       " WHERE sender_fingerprint = ? AND created_at >= ?", (sender_fingerprint, cutoff)).fetchone()[0]
    return (used + incoming_bytes) <= SENDER_HOURLY_BYTES_BUDGET


def _enforce_global_send_sink_cap(db: sqlite3.Connection) -> None:
    """send_sink exists to cost undeliverable sends the same work as real ones — it must never become an
    unbounded store. Over the global cap, the oldest rows go first. Never an error, never a different reply."""
    total = db.execute("SELECT COALESCE(SUM(LENGTH(CAST(encrypted_blob AS BLOB))), 0) FROM send_sink").fetchone()[0]
    while total > GLOBAL_SEND_SINK_BYTES_CAP:
        rows = db.execute("SELECT id, LENGTH(CAST(encrypted_blob AS BLOB)) FROM send_sink ORDER BY id ASC LIMIT 256").fetchall()
        if not rows:
            break
        for row_id, size in rows:
            if total <= GLOBAL_SEND_SINK_BYTES_CAP:
                break
            db.execute("DELETE FROM send_sink WHERE id = ?", (row_id,))
            total -= size


@app.post("/send", dependencies=[Depends(require_full_mode)])
async def send_message(req: SendMessageRequest):
    """Queue an encrypted message for a registered identity.

    Messages are stored as opaque encrypted blobs — the satellite
    cannot read them. Only the planet with the private key can decrypt.
    Sender must be in recipient's allowed list, and the recipient must not have blocked it (either way).
    A sender who may not deliver gets the SAME reply, after the same work, as one who did (SEND_ACK).
    """
    db = get_db()
    try:
        # The sender's OWN checks: they say nothing about the recipient, so they keep their own answers.
        # Verify sender owns the key (prevent impersonation)
        if not verify_request_signature(req.sender_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own the sender key")

        # Per-identity rate limit (contain compromised identity flooding)
        if not check_identity_send_rate(req.sender_fingerprint):
            raise HTTPException(status_code=429, detail="Per-identity send rate limit exceeded (10/min)")

        # Encryption enforcement — reject plaintext. Before any standing check: the same answer whoever the recipient is.
        plaintext_err = reject_plaintext(req.encrypted_blob)
        if plaintext_err:
            audit(db, "plaintext_rejected", req.recipient)   # audit: never the sender
            db.commit()
            raise HTTPException(status_code=400, detail=plaintext_err)

        # The sender's own hourly byte budget: shared across delivered and sunk rows, so the sink is never a multiplier.
        if not _check_sender_hourly_budget(db, req.sender_fingerprint, len(req.encrypted_blob.encode()), datetime.now(timezone.utc)):
            raise HTTPException(status_code=429, detail="Per-sender hourly byte budget exceeded")

        # Standing: registered, not blocked either way, allowed, room in bytes. All read every time; one reply.
        init_block_table()
        deliver = _send_deliverable(db, req.sender_fingerprint, req.recipient, len(req.encrypted_blob.encode()))
        now = datetime.now(timezone.utc)
        db.execute("DELETE FROM send_sink WHERE created_at < ?",
                   ((now - timedelta(seconds=SEND_SINK_TTL_SECONDS)).isoformat(),))
        table = "messages" if deliver else "send_sink"
        db.execute(
            f"INSERT INTO {table} (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
            (req.recipient, req.sender_fingerprint, req.encrypted_blob, now.isoformat())
        )
        _enforce_global_send_sink_cap(db)
        # audit: no sender, no message id (a join key to who sent it). The owner's trail may say a send was sunk, not by whom.
        audit(db, "message_queued" if deliver else "send_sunk", req.recipient)
        db.commit()

        return dict(SEND_ACK)
    finally:
        db.close()


# ── /send/batch: one signed envelope carrying up to MAX_BATCH_ITEMS cells ──
# The wire unit is the BATCH, never the item: one signature over a canonical binary preimage of every
# (recipient, blob) pair in order, one nonce, one per-identity rate hit, one audit row, one transaction,
# one byte-identical SEND_ACK when it all completes. Anything wrong anywhere refuses the WHOLE batch:
# nothing is inserted, nothing is committed, no recipient standing is read before the signature passes.


def batch_items_digest(items) -> bytes:
    """Canonical digest of the ordered (recipient, encrypted_blob) pairs: u16be-length-prefixed recipient
    then u32be-length-prefixed blob per item, all concatenated and sha256'd once."""
    import struct as _struct
    buf = b""
    for recipient, blob in items:
        r_bytes = recipient.encode("utf-8")
        b_bytes = blob.encode("utf-8")
        buf += _struct.pack(">H", len(r_bytes)) + r_bytes + _struct.pack(">I", len(b_bytes)) + b_bytes
    return hashlib.sha256(buf).digest()


def send_batch_preimage(fingerprint: str, ts: int, nonce_bytes: bytes, n_items: int, items_digest: bytes) -> bytes:
    """Length-prefixed (u32be) concatenation of exactly six fields, in order — domain label, fingerprint,
    big-endian timestamp, the 16-byte nonce, big-endian item count, the 32-byte items digest."""
    import struct as _struct
    assert len(nonce_bytes) == 16 and len(items_digest) == 32
    out = b""
    for field in (
        BATCH_SIGNATURE_LABEL,
        fingerprint.encode("utf-8"),
        _struct.pack(">q", ts),
        nonce_bytes,
        _struct.pack(">I", n_items),
        items_digest,
    ):
        out += _struct.pack(">I", len(field)) + field
    return out


def verify_batch_signature(db: sqlite3.Connection, fingerprint: str, ts: int, nonce_bytes: bytes,
                           items_pairs, sig_bytes: bytes) -> bool:
    """Freshness, revocation, key ownership, and nonce replay for one batch — ALL before any recipient read."""
    import base64 as _b64
    now = int(time.time())
    if abs(now - ts) > BATCH_FRESHNESS_WINDOW:
        return False
    revoked = db.execute("SELECT revoked_at, reason FROM revocations WHERE fingerprint = ?", (fingerprint,)).fetchone()
    if revoked:
        return False
    identity = db.execute("SELECT public_key, sig_pubkey FROM identities WHERE fingerprint = ?", (fingerprint,)).fetchone()
    if not identity:
        return False
    digest = batch_items_digest(items_pairs)
    preimage = send_batch_preimage(fingerprint, ts, nonce_bytes, len(items_pairs), digest)
    sig_pubkey_hex = identity["sig_pubkey"] if "sig_pubkey" in identity.keys() else None
    verified = False
    if sig_pubkey_hex:
        try:
            auth_pk = bytes.fromhex(sig_pubkey_hex)
        except ValueError:
            auth_pk = None
        if auth_pk and _verify_with_key(auth_pk, sig_bytes, preimage):
            verified = True
    elif GATED_A_ACCEPT_LEGACY_BARE and not sig_pubkey_hex:
        verified = _verify_with_key(_b64.b64decode(identity["public_key"]), sig_bytes, preimage)
    if not verified:
        return False
    # Nonce replay: prune rows outside the window, then refuse anything already seen inside it.
    nonce_hex = nonce_bytes.hex()
    db.execute("DELETE FROM batch_nonces WHERE ts < ?", (now - BATCH_FRESHNESS_WINDOW,))
    if db.execute("SELECT 1 FROM batch_nonces WHERE sender_fingerprint = ? AND nonce = ?", (fingerprint, nonce_hex)).fetchone():
        return False
    return True


@app.post("/send/batch", dependencies=[Depends(require_full_mode)])
async def send_batch(req: SendBatchRequest):
    """Queue up to MAX_BATCH_ITEMS encrypted cells for registered identities, all-or-nothing.

    The order of work is the security contract: caps first (before any crypto), the batch signature
    with freshness and nonce replay second (before ANY recipient standing read), the sender's own rate
    and plaintext checks third, then one transaction that either inserts every row or nothing at all.
    A batch mixing deliverable and undeliverable recipients gets the SAME reply as a clean one."""
    import base64 as _b64

    # Caps first: they say nothing about any recipient and cost no crypto.
    if len(req.items) == 0:
        raise HTTPException(status_code=400, detail="Empty batch")
    if len(req.items) > MAX_BATCH_ITEMS:
        raise HTTPException(status_code=413, detail="Batch too large")
    for item in req.items:
        if len(item.encrypted_blob.encode("utf-8")) > MAX_BATCH_BLOB_BYTES:
            raise HTTPException(status_code=413, detail="Batch item too large")
        if len(item.recipient.encode("utf-8")) > 65535:
            raise HTTPException(status_code=400, detail="Recipient too long")

    # Parse (ts, nonce, signature): ONE form only — separate fields. No packed alias, so there is exactly
    # one wire shape a batch can ever take.
    if req.ts is None or req.nonce is None:
        raise HTTPException(status_code=401, detail="Invalid batch signature")
    try:
        ts = req.ts
        nonce_bytes = bytes.fromhex(req.nonce)
        if len(nonce_bytes) != 16:
            raise ValueError("nonce must be exactly 16 bytes")
        sig_bytes = _b64.b64decode(req.signature.replace(" ", "+"))
    except (ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid batch signature")

    db = get_db()
    try:
        items_pairs = [(item.recipient, item.encrypted_blob) for item in req.items]
        # Signature + freshness + nonce replay — BEFORE any recipient standing read.
        if not verify_batch_signature(db, req.sender_fingerprint, ts, nonce_bytes, items_pairs, sig_bytes):
            raise HTTPException(status_code=401, detail="Invalid batch signature")

        # The sender's own rate: the whole batch counts as ONE send.
        if not check_identity_send_rate(req.sender_fingerprint):
            raise HTTPException(status_code=429, detail="Per-identity send rate limit exceeded (10/min)")

        # Plaintext check on ALL items before ANY insert: nothing partial ever lands.
        for item in req.items:
            plaintext_err = reject_plaintext(item.encrypted_blob)
            if plaintext_err:
                raise HTTPException(status_code=400, detail=plaintext_err)

        # The sender's own hourly byte budget for the WHOLE batch, before anything lands.
        incoming = sum(len(item.encrypted_blob.encode("utf-8")) for item in req.items)
        if not _check_sender_hourly_budget(db, req.sender_fingerprint, incoming, datetime.now(timezone.utc)):
            raise HTTPException(status_code=429, detail="Per-sender hourly byte budget exceeded")

        init_block_table()
        now = datetime.now(timezone.utc)
        try:
            db.execute("INSERT INTO batch_nonces (sender_fingerprint, nonce, ts) VALUES (?, ?, ?)",
                       (req.sender_fingerprint, nonce_bytes.hex(), ts))
        except sqlite3.IntegrityError:
            # A concurrent batch with the same nonce won the race between our replay check and this insert.
            db.rollback()
            raise HTTPException(status_code=401, detail="Invalid batch signature")
        db.execute("DELETE FROM send_sink WHERE created_at < ?",
                   ((now - timedelta(seconds=SEND_SINK_TTL_SECONDS)).isoformat(),))
        for item in req.items:
            deliver = _send_deliverable(db, req.sender_fingerprint, item.recipient, len(item.encrypted_blob.encode("utf-8")))
            table = "messages" if deliver else "send_sink"
            db.execute(
                f"INSERT INTO {table} (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
                (item.recipient, req.sender_fingerprint, item.encrypted_blob, now.isoformat())
            )
        _enforce_global_send_sink_cap(db)
        # One audit row for the whole batch: no recipient, no sender, no item join key.
        audit(db, "batch_queued")
        db.commit()

        return dict(SEND_ACK)
    finally:
        db.close()


@app.get("/retrieve/{fingerprint}", dependencies=[Depends(require_full_mode)])
async def retrieve_messages(
    fingerprint: str,
    limit: int = 50,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Retrieve pending messages for a planet that just came online.

    Requires X-Signature header: Ed25519(sk, fingerprint:timestamp_minute).
    This proves the requester holds the private key — prevents anyone who
    knows a fingerprint from draining someone else's message queue.

    Messages are marked as retrieved but kept for the retention period.
    The planet decrypts them locally with its private key.
    """
    db = get_db()
    try:
        # Verify identity exists
        identity = db.execute(
            "SELECT fingerprint FROM identities WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not registered")

        # Verify signature — prove you hold the private key
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid or missing signature. Sign: Ed25519(sk, fingerprint:timestamp_minute)")

        # Get pending messages: one page. The client acks what it saved and asks again until a page comes back short.
        page = max(1, min(int(limit), RETRIEVE_LIMIT_MAX))
        messages = db.execute(
            "SELECT id, sender_fingerprint, encrypted_blob, created_at FROM messages WHERE recipient = ? AND retrieved = 0 ORDER BY created_at ASC, id ASC LIMIT ?",
            (fingerprint, page)
        ).fetchall()

        # NOTE: Messages are NOT marked as retrieved here.
        # Client must call POST /ack/{fingerprint} with message IDs
        # after saving them to disk. This prevents message loss if the
        # client crashes between retrieve and write.
        msg_ids = [m["id"] for m in messages]

        # Update last_seen
        db.execute(
            "UPDATE identities SET last_seen = ? WHERE fingerprint = ?",
            (now_iso(), fingerprint)
        )
        db.commit()

        return {
            "fingerprint": fingerprint,
            "count": len(messages),
            "messages": [
                {
                    "id": m["id"],
                    "sender": m["sender_fingerprint"],
                    "encrypted_blob": m["encrypted_blob"],
                    "queued_at": m["created_at"],
                }
                for m in messages
            ],
        }
    finally:
        db.close()


# ── Acknowledge Retrieved Messages ─────────────────────────

@app.post("/ack/{fingerprint}", dependencies=[Depends(require_full_mode)])
async def ack_messages(
    fingerprint: str,
    body: dict,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Acknowledge that messages have been safely written to disk.

    Client calls this AFTER saving retrieved messages locally.
    Only then does the server mark them as retrieved.

    Body: {"message_ids": [1, 2, 3]}
    """
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature")

        msg_ids = body.get("message_ids", [])
        if not msg_ids:
            return {"acked": 0}
        msg_ids = msg_ids[:1000]  # Cap to prevent unbounded SQL IN clause

        # Only ack messages that belong to this fingerprint (prevent cross-user ack)
        placeholders = ",".join("?" * len(msg_ids))
        db.execute(
            f"UPDATE messages SET retrieved = 1, retrieved_at = ? WHERE id IN ({placeholders}) AND recipient = ?",
            [now_iso()] + msg_ids + [fingerprint]
        )
        audit(db, "messages_acked", fingerprint, f"count={len(msg_ids)}")
        db.commit()

        return {"acked": len(msg_ids)}
    finally:
        db.close()


# ── Delivery Guarantees ────────────────────────────────────

@app.get("/msg/status/{message_id}")
async def message_status(
    message_id: int,
    fingerprint: str = "",
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Check the status of a message in your own queue: queued, delivered (retrieved) or expired (TTL exceeded).

    Requires fingerprint query param + X-Signature header. Only the RECIPIENT gets an answer:
    a sender or a stranger gets the same 404 as an id that doesn't exist. Answering the sender let a cut sender scan for
    its message (a sunk one never appears) and made "retrieved" a read receipt and online signal.
    """
    db = get_db()
    try:
        if not fingerprint or not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid or missing fingerprint/X-Signature")

        msg = db.execute(
            "SELECT id, sender_fingerprint, recipient, retrieved, retrieved_at, created_at FROM messages WHERE id = ?",
            (message_id,)
        ).fetchone()
        # Only the recipient: anyone else gets exactly the answer for a missing id
        if not msg or msg["recipient"] != fingerprint:
            raise HTTPException(status_code=404, detail="Message not found")

        # Check TTL (UNDELIVERED_MSG_TTL_DAYS, default 30)
        from datetime import timedelta
        created = datetime.fromisoformat(msg["created_at"].replace("Z", "+00:00"))
        ttl_expired = datetime.now(created.tzinfo) - created > timedelta(seconds=UNDELIVERED_MSG_TTL_SECONDS)

        if msg["retrieved"]:
            status = "delivered"
        elif ttl_expired:
            status = "expired"
        else:
            status = "queued"

        return {
            "message_id": msg["id"],
            "status": status,
            "queued_at": msg["created_at"],
            "delivered_at": msg["retrieved_at"],
        }
    finally:
        db.close()


@app.post("/msg/cleanup")
async def message_cleanup(admin_key: str = Header(None, alias="X-Admin-Key")):
    """Purge expired messages (TTL = UNDELIVERED_MSG_TTL_DAYS, default 30). Run periodically or on heartbeat.

    Requires X-Admin-Key header (SATELLITE_ADMIN_KEY env var).
    """
    expected_key = os.environ.get("SATELLITE_ADMIN_KEY", "")
    if not expected_key or not hmac.compare_digest(admin_key or "", expected_key):
        raise HTTPException(status_code=403, detail="Unauthorized — admin key required")

    db = get_db()
    try:
        count = _purge_unacknowledged(db)
        db.commit()
        return {"status": "ok", "purged": count}
    finally:
        db.close()


@app.post("/heartbeat")
async def heartbeat(req: HeartbeatRequest):
    """Planet checks in — updates last_seen, returns pending count."""
    db = get_db()
    try:
        # Auth: prove you own this fingerprint
        if not verify_request_signature(req.fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        identity = db.execute(
            "SELECT fingerprint FROM identities WHERE fingerprint = ?",
            (req.fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not registered")

        db.execute(
            "UPDATE identities SET last_seen = ? WHERE fingerprint = ?",
            (now_iso(), req.fingerprint)
        )
        pending = db.execute(
            "SELECT COUNT(*) FROM messages WHERE recipient = ? AND retrieved = 0",
            (req.fingerprint,)
        ).fetchone()[0]
        db.commit()

        return {"status": "alive", "pending": pending, "last_seen": now_iso()}
    finally:
        db.close()


# /directory REMOVED — svrnty launch Option-C, 2026-09-28 (launch directive: no
# enumerable central registry / stranger-lookup). This endpoint was an UNAUTHENTICATED
# public enumeration of every identity (fingerprint, display_name, last_seen) — a
# scraper/deanon target, the exact sovereignty drift Option-C eliminates. Discovery is
# by-card only; there is no who's-who list. Verified 0 web-client callers before the cut
# (deployed-bundle grep). NOTE: /identities (the authenticated list) is retained
# for now — client-kit tooling still depends on it; it is removed together with the
# identities table in the blind-router step of the C substrate rewrite.


@app.get("/audit/{fingerprint}")
async def get_audit_log(
    fingerprint: str,
    limit: int = 50,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Append-only audit log — the satellite's integrity guarantee.

    Planets can verify their satellite hasn't been tampered with
    by checking the audit trail against their local logs.

    Requires X-Signature: Ed25519(sk, fingerprint:timestamp_minute).
    Only the identity owner can read their own audit trail.
    """
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid or missing X-Signature header")
        entries = db.execute(
            "SELECT event, details, timestamp FROM audit_log WHERE fingerprint = ? ORDER BY timestamp DESC LIMIT ?",
            (fingerprint, limit)
        ).fetchall()

        return {
            "fingerprint": fingerprint,
            "entries": [dict(e) for e in entries],
        }
    finally:
        db.close()


# ── Trust Handshake Relay ────────────────────────────────

def init_handshake_table():
    db = get_db()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS handshakes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                initiator TEXT NOT NULL REFERENCES identities(fingerprint),
                target TEXT NOT NULL REFERENCES identities(fingerprint),
                state TEXT NOT NULL DEFAULT 'hello_sent',
                messages TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_handshakes_target
                ON handshakes(target, state);
            CREATE INDEX IF NOT EXISTS idx_handshakes_initiator
                ON handshakes(initiator, state);
        """)
        db.close()
    except Exception:
        db.close()


# The handshake routes (/handshake/initiate, /handshake/pending/{fp}, /handshake/respond) are removed: initiate
# checked neither the target's blocks nor their allow-list, and no client calls them (trust grows through the Gate and the pass
# exchange). The table and its sweep in _purge_audit stay, so rows from before are still purged.


# ── Block ────────────────────────────────────────────────
#
# Block is silent and one-way. The blocked person is NOT notified.
# Block prevents: PSI sessions, message delivery.
# Unblock removes the block record. No notification either way.

class BlockRequest(BaseModel):
    blocker_fingerprint: str = Field(..., min_length=8, max_length=128)
    blocked_fingerprint: str = Field(..., min_length=8, max_length=128)
    signature: str = Field(..., description="Ed25519 signature proving ownership of blocker key")


def init_block_table():
    db = get_db()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS blocks (
                blocker TEXT NOT NULL REFERENCES identities(fingerprint),
                blocked TEXT NOT NULL REFERENCES identities(fingerprint),
                created_at TEXT NOT NULL,
                PRIMARY KEY (blocker, blocked)
            );
            CREATE INDEX IF NOT EXISTS idx_blocks_blocked
                ON blocks(blocked);
        """)
    except sqlite3.OperationalError:
        pass
    finally:
        db.close()


def is_blocked(db: sqlite3.Connection, fp_a: str, fp_b: str) -> bool:
    """Check if either party has blocked the other."""
    row = db.execute(
        "SELECT 1 FROM blocks WHERE (blocker = ? AND blocked = ?) OR (blocker = ? AND blocked = ?)",
        (fp_a, fp_b, fp_b, fp_a)
    ).fetchone()
    return row is not None


@app.post("/trust/block")
async def block_identity(req: BlockRequest):
    """Block another identity. Silent — no notification to the blocked party.
    Prevents PSI, messaging between these parties."""
    init_block_table()
    db = get_db()
    try:
        if not verify_request_signature(req.blocker_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature")

        if req.blocker_fingerprint == req.blocked_fingerprint:
            raise HTTPException(status_code=400, detail="Cannot block yourself")

        now = now_iso()
        try:
            db.execute(
                "INSERT INTO blocks (blocker, blocked, created_at) VALUES (?, ?, ?)",
                (req.blocker_fingerprint, req.blocked_fingerprint, now)
            )
        except sqlite3.IntegrityError:
            return {"status": "already_blocked"}

        audit(db, "block", req.blocker_fingerprint)   # audit: never who was blocked
        db.commit()

        return {"status": "blocked", "message": "Identity blocked. They will not be notified."}
    finally:
        db.close()


@app.post("/trust/unblock")
async def unblock_identity(req: BlockRequest):
    """Unblock an identity. Silent — no notification."""
    init_block_table()
    db = get_db()
    try:
        if not verify_request_signature(req.blocker_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature")

        result = db.execute(
            "DELETE FROM blocks WHERE blocker = ? AND blocked = ?",
            (req.blocker_fingerprint, req.blocked_fingerprint)
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="No block found")

        audit(db, "unblock", req.blocker_fingerprint)   # audit: never who
        db.commit()

        return {"status": "unblocked"}
    finally:
        db.close()


# ── Identity Deletion ────────────────────────────────────
#
# User-facing DELETE with signed challenge. Removes:
# - Identity record
# - All allowed_senders entries (by and for this identity)
# - All pending messages
# - All PSI sessions
# - All blocks (by and against)
# - All group memberships

class DeleteIdentityRequest(BaseModel):
    fingerprint: str = Field(..., min_length=8, max_length=128)
    signature: str = Field(..., description="Ed25519 signature proving key ownership")
    confirm: str = Field(..., pattern="^DELETE_MY_IDENTITY$",
                         description="Must be exactly 'DELETE_MY_IDENTITY'")


@app.delete("/identity/{fingerprint}")
async def delete_identity(fingerprint: str, req: DeleteIdentityRequest):
    """Permanently delete an identity and all associated data.
    Requires signature proof and explicit confirmation string."""
    if req.fingerprint != fingerprint:
        raise HTTPException(status_code=400, detail="Fingerprint mismatch")

    db = get_db()
    try:
        if not verify_request_signature(fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        identity = db.execute(
            "SELECT fingerprint FROM identities WHERE fingerprint = ?",
            (fingerprint,)
        ).fetchone()
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not found")

        now = now_iso()

        # Count what we're deleting (for audit)
        allowed_count = db.execute(
            "SELECT COUNT(*) as c FROM allowed_senders WHERE owner_fingerprint = ? OR sender_fingerprint = ?",
            (fingerprint, fingerprint)
        ).fetchone()["c"]
        msg_count = db.execute(
            "SELECT COUNT(*) as c FROM messages WHERE recipient = ?",
            (fingerprint,)
        ).fetchone()["c"]

        # Delete in order: dependent tables first
        try:
            db.execute("DELETE FROM blocks WHERE blocker = ? OR blocked = ?", (fingerprint, fingerprint))
        except sqlite3.OperationalError:
            pass  # table may not exist

        try:
            db.execute("DELETE FROM psi_sessions WHERE initiator = ? OR responder = ?", (fingerprint, fingerprint))
        except sqlite3.OperationalError:
            pass

        try:
            db.execute("DELETE FROM group_members WHERE fingerprint = ?", (fingerprint,))
        except sqlite3.OperationalError:
            pass

        try:
            db.execute("DELETE FROM contact_cards WHERE owner_fingerprint = ? OR recipient_fingerprint = ?", (fingerprint, fingerprint))
        except sqlite3.OperationalError:
            pass

        # Remove from allowed_senders (both as owner and as sender)
        db.execute("DELETE FROM allowed_senders WHERE owner_fingerprint = ? OR sender_fingerprint = ?",
                   (fingerprint, fingerprint))
        db.execute("DELETE FROM allowed_clock WHERE owner_fingerprint = ? OR sender_fingerprint = ?",
                   (fingerprint, fingerprint))
        db.execute("DELETE FROM messages WHERE recipient = ?", (fingerprint,))
        db.execute("DELETE FROM identities WHERE fingerprint = ?", (fingerprint,))

        audit(db, "identity_deleted", fingerprint,
              f"allowed={allowed_count},messages={msg_count},deleted_at={now}")
        db.commit()

        return {
            "status": "deleted",
            "fingerprint": fingerprint,
            "deleted": {
                "allowed_senders": allowed_count,
                "messages": msg_count,
            },
            "message": "Identity and all associated data permanently deleted."
        }
    finally:
        db.close()


# ── Contact Cards ─────────────────────────────────────────
#
# Per-recipient encrypted contact info. Alice encrypts her contact
# card specifically for Bob using Bob's public key. Only Bob can
# decrypt it. The satellite stores opaque encrypted blobs.
#
# This enables: "Share my phone with Bob but not Carol."

class ContactCardStoreRequest(BaseModel):
    owner_fingerprint: str = Field(..., min_length=8, max_length=128)
    recipient_fingerprint: str = Field(..., min_length=8, max_length=128)
    encrypted_card: str = Field(..., max_length=65536,
                                description="Encrypted contact card blob (encrypted with recipient's public key)")
    signature: str = Field(..., description="Ed25519 signature proving ownership")


def init_contact_card_table():
    db = get_db()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS contact_cards (
                owner_fingerprint TEXT NOT NULL REFERENCES identities(fingerprint),
                recipient_fingerprint TEXT NOT NULL REFERENCES identities(fingerprint),
                encrypted_card TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (owner_fingerprint, recipient_fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_contact_cards_recipient
                ON contact_cards(recipient_fingerprint);
        """)
    except sqlite3.OperationalError:
        pass
    finally:
        db.close()


@app.post("/contact-card/store")
async def store_contact_card(req: ContactCardStoreRequest):
    """Store an encrypted contact card for a specific recipient.
    Overwrites any existing card for the same owner→recipient pair."""
    init_contact_card_table()
    init_block_table()
    db = get_db()
    try:
        # The owner's OWN checks keep their answers: they say nothing about the recipient.
        if not verify_request_signature(req.owner_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature")
        if not db.execute("SELECT 1 FROM identities WHERE fingerprint = ?", (req.owner_fingerprint,)).fetchone():
            raise HTTPException(status_code=404, detail="Identity not registered")

        # Check plaintext. Before any standing check: the same answer whoever the recipient is.
        plaintext_err = reject_plaintext(req.encrypted_card)
        if plaintext_err:
            raise HTTPException(status_code=400, detail=plaintext_err)

        # Standing: recipient registered and not blocked either way. Both read every time; a
        # card that may not reach the recipient lands in card_sink with the same upsert and notification work; one reply.
        registered = db.execute("SELECT 1 FROM identities WHERE fingerprint = ?", (req.recipient_fingerprint,)).fetchone() is not None
        blocked = is_blocked(db, req.owner_fingerprint, req.recipient_fingerprint)
        deliver = registered and not blocked
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        old = (now_dt - timedelta(seconds=SEND_SINK_TTL_SECONDS)).isoformat()
        db.execute("DELETE FROM card_sink WHERE updated_at < ?", (old,))
        db.execute("DELETE FROM send_sink WHERE created_at < ?", (old,))
        cards = "contact_cards" if deliver else "card_sink"
        db.execute(f"""
            INSERT INTO {cards} (owner_fingerprint, recipient_fingerprint, encrypted_card, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(owner_fingerprint, recipient_fingerprint)
            DO UPDATE SET encrypted_card = excluded.encrypted_card, updated_at = excluded.updated_at
        """, (req.owner_fingerprint, req.recipient_fingerprint, req.encrypted_card, now))

        # Notify recipient (a sunk card's notice goes to send_sink: nobody reads it)
        notification = json.dumps({
            "type": "contact_card_shared",
            "from": req.owner_fingerprint,
            "updated_at": now,
        })
        queue = "messages" if deliver else "send_sink"
        db.execute(
            f"INSERT INTO {queue} (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
            (req.recipient_fingerprint, "satellite:contact", notification, now)
        )

        audit(db, "contact_card_stored" if deliver else "contact_card_sunk", req.owner_fingerprint)   # audit: never the recipient
        db.commit()

        return {"status": "stored", "updated_at": now}
    finally:
        db.close()


@app.get("/contact-card/{fingerprint}")
async def get_contact_cards(fingerprint: str, signature: str = ""):
    """Get all contact cards shared with this fingerprint."""
    init_contact_card_table()
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        cards = db.execute(
            "SELECT owner_fingerprint, encrypted_card, updated_at FROM contact_cards WHERE recipient_fingerprint = ? ORDER BY updated_at DESC",
            (fingerprint,)
        ).fetchall()

        return {
            "fingerprint": fingerprint,
            "cards": [
                {
                    "from": c["owner_fingerprint"],
                    "encrypted_card": c["encrypted_card"],
                    "updated_at": c["updated_at"],
                }
                for c in cards
            ],
        }
    finally:
        db.close()


@app.delete("/contact-card/{owner_fingerprint}/{recipient_fingerprint}")
async def revoke_contact_card(owner_fingerprint: str, recipient_fingerprint: str, signature: str = ""):
    """Revoke a shared contact card. Only the owner can revoke.
    A card stored for someone who blocked you (or who doesn't exist) sits in card_sink, so a
    "not found" here would tell you so. Both tables are cleared every time and the answer is always {"status": "revoked"}
    (idempotent; revoking a card that was never stored answers the same)."""
    init_contact_card_table()
    db = get_db()
    try:
        if not verify_request_signature(owner_fingerprint, signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature")

        for table in ("contact_cards", "card_sink"):
            db.execute(
                f"DELETE FROM {table} WHERE owner_fingerprint = ? AND recipient_fingerprint = ?",
                (owner_fingerprint, recipient_fingerprint)
            )

        audit(db, "contact_card_revoked", owner_fingerprint)   # audit: never the recipient
        db.commit()

        return {"status": "revoked"}
    finally:
        db.close()


# ── Candle — Signed Trust Graph Export ────────────────────


class CandleStoreRequest(BaseModel):
    fingerprint: str = Field(..., min_length=8, max_length=128)
    candle_json: str = Field(..., description="Signed Candle JSON string")
    signature: str = Field(..., description="Ed25519 signature for auth")


@app.post("/candle/generate")
async def candle_generate(
    fingerprint: str = "",
    signature: str = Header("", alias="X-Signature"),
):
    """Assemble unsigned Candle from satellite records. Client signs locally.

    Phase 2: Candle now contains allowed_senders list instead of trust edges.
    Trust graph lives on the phone — candle is a satellite state snapshot.
    """
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, signature, db):
            raise HTTPException(status_code=403, detail="Signature verification failed")

        # Gather allowed senders
        allowed = db.execute("""
            SELECT sender_fingerprint, added_at
            FROM allowed_senders WHERE owner_fingerprint = ?
            ORDER BY sender_fingerprint
        """, (fingerprint,)).fetchall()

        # Compute audit chain hash
        audit_rows = db.execute("""
            SELECT event, details, timestamp FROM audit_log
            WHERE fingerprint = ? ORDER BY id
        """, (fingerprint,)).fetchall()

        audit_chain_hash = _audit_chain_hash(audit_rows)

        # Look up satellite_url from identity
        identity = db.execute(
            "SELECT satellite_url FROM identities WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()

        candle = {
            "version": 3,
            "type": "candle",
            "fingerprint": fingerprint,
            "generated_at": now_iso(),
            # C2: publish only an injective HASH of the allowed-senders set (+ its
            # cardinality), never the raw list — this candle is served
            # unauthenticated via GET /candle/{fingerprint}.
            "allowed_senders_hash": _allowed_senders_hash(a["sender_fingerprint"] for a in allowed),
            "allowed_senders_count": len(allowed),
            "audit_chain_hash": audit_chain_hash,
            "audit_entry_count": len(audit_rows),
            "satellite_url": identity["satellite_url"] if identity and identity["satellite_url"] else None,
        }

        return {"status": "unsigned", "candle": candle}
    finally:
        db.close()


@app.post("/candle/store")
async def candle_store(req: CandleStoreRequest):
    """Store a signed Candle. Client must sign it before uploading."""
    db = get_db()
    try:
        if not verify_request_signature(req.fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Signature verification failed")

        # Validate the candle JSON
        try:
            candle = json.loads(req.candle_json)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        if candle.get("type") != "candle":
            raise HTTPException(status_code=400, detail="Not a candle")
        if candle.get("fingerprint") != req.fingerprint:
            raise HTTPException(status_code=400, detail="Fingerprint mismatch")
        if "signature" not in candle:
            raise HTTPException(status_code=400, detail="Candle must be signed before storing")

        # C2 ingress invariant: candle_store is the storage chokepoint that feeds
        # the unauthenticated GET /candle/{fingerprint}. Reject any candle that
        # carries the raw allowed_senders list, so a hand-crafted candle cannot
        # bypass the candle_generate assembler and re-introduce the leak. This is
        # what makes "no stored candle carries the raw list" unbypassable.
        if "allowed_senders" in candle:
            raise HTTPException(
                status_code=400,
                detail="Candle must carry allowed_senders_hash, not the raw allowed_senders list",
            )
        if candle.get("version", 0) < 3 or "allowed_senders_hash" not in candle:
            raise HTTPException(
                status_code=400,
                detail="Candle must be version >= 3 and carry allowed_senders_hash",
            )

        # Determine version
        latest = db.execute(
            "SELECT MAX(version) as v FROM candles WHERE fingerprint = ?",
            (req.fingerprint,)
        ).fetchone()
        version = (latest["v"] or 0) + 1

        db.execute(
            "INSERT INTO candles (fingerprint, version, candle_json, created_at) VALUES (?, ?, ?, ?)",
            (req.fingerprint, version, req.candle_json, now_iso())
        )

        # Audit
        db.execute(
            "INSERT INTO audit_log (event, fingerprint, details, timestamp) VALUES (?, ?, ?, ?)",
            ("candle_stored", req.fingerprint, f"version={version}", now_iso())
        )
        db.commit()

        return {"status": "stored", "version": version}
    finally:
        db.close()


@app.get("/candle/{fingerprint}")
async def candle_get(fingerprint: str):
    """Retrieve the latest signed Candle for a fingerprint. Public — no auth required."""
    db = get_db()
    try:
        row = db.execute(
            "SELECT candle_json, version, created_at FROM candles WHERE fingerprint = ? ORDER BY version DESC LIMIT 1",
            (fingerprint,)
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="No candle found")

        return {
            "status": "found",
            "version": row["version"],
            "created_at": row["created_at"],
            "candle": json.loads(row["candle_json"]),
        }
    finally:
        db.close()


@app.get("/candle/verify/{fingerprint}")
async def candle_verify(fingerprint: str):
    """Verify a stored Candle against current satellite state."""
    db = get_db()
    try:
        row = db.execute(
            "SELECT candle_json FROM candles WHERE fingerprint = ? ORDER BY version DESC LIMIT 1",
            (fingerprint,)
        ).fetchone()

        if not row:
            raise HTTPException(status_code=404, detail="No candle found")

        candle = json.loads(row["candle_json"])
        candle_version = candle.get("version", 2)
        checks = []

        # 1. Verify signature exists
        has_sig = "signature" in candle
        checks.append({"check": "signature_present", "pass": has_sig})

        # 2. Verify audit chain hash matches current state
        audit_rows = db.execute("""
            SELECT event, details, timestamp FROM audit_log
            WHERE fingerprint = ? ORDER BY id
        """, (fingerprint,)).fetchall()

        if candle_version >= 3:
            current_hash = _audit_chain_hash(audit_rows)
        else:
            # Legacy v2 candle: recompute with the original (non-injective) concat
            # it was built with, so pre-existing candles still verify.
            audit_concat = "".join(
                f"{a['event']}:{a['details']}:{a['timestamp']}" for a in audit_rows
            )
            current_hash = hashlib.sha256(audit_concat.encode()).hexdigest()
        candle_hash = candle.get("audit_chain_hash", "")
        audit_match = current_hash == candle_hash
        checks.append({
            "check": "audit_chain_hash",
            "pass": audit_match,
            "detail": "matches current state" if audit_match else "diverged — state changed since candle was generated",
        })

        # 3. Cross-check allowed senders against current state
        current_allowed_rows = db.execute(
            "SELECT sender_fingerprint FROM allowed_senders WHERE owner_fingerprint = ?",
            (fingerprint,)
        ).fetchall()
        current_allowed = set(r["sender_fingerprint"] for r in current_allowed_rows)
        if candle_version >= 3:
            # v3 candle carries only the injective hash + count, never the raw list.
            current_allowed_hash = _allowed_senders_hash(current_allowed)
            allowed_match = candle.get("allowed_senders_hash", "") == current_allowed_hash
            candle_count = candle.get("allowed_senders_count", 0)
        else:
            candle_allowed = set(a.get("fingerprint", "") for a in candle.get("allowed_senders", []))
            allowed_match = candle_allowed == current_allowed
            candle_count = len(candle_allowed)
        checks.append({
            "check": "allowed_senders",
            "pass": allowed_match,
            "candle_count": candle_count,
            "current_count": len(current_allowed),
            "detail": "matches" if allowed_match else "diverged — allowed list changed since candle",
        })

        all_pass = has_sig and audit_match and allowed_match

        return {
            "status": "verified" if all_pass else "diverged",
            "checks": checks,
            "note": "diverged means state changed since candle was generated — not necessarily invalid" if not all_pass else None,
        }
    finally:
        db.close()


@app.get("/candle/history/{fingerprint}")
async def candle_history(fingerprint: str):
    """List all Candle versions for a fingerprint (timestamps only)."""
    db = get_db()
    try:
        rows = db.execute(
            "SELECT version, created_at FROM candles WHERE fingerprint = ? ORDER BY version DESC",
            (fingerprint,)
        ).fetchall()

        return {
            "fingerprint": fingerprint,
            "count": len(rows),
            "versions": [{"version": r["version"], "created_at": r["created_at"]} for r in rows],
        }
    finally:
        db.close()


# ── Group Messaging ──────────────────────────────────────

class CreateGroupRequest(BaseModel):
    creator_fingerprint: str = Field(..., min_length=8, max_length=128)
    name: str = Field(..., min_length=1, max_length=128)
    member_fingerprints: list[str] = Field(..., min_length=1, max_length=100)
    signature: str = Field(..., description="Ed25519 signature proving creator key ownership")
    encrypted_keys: dict[str, dict] = Field(
        ..., description="Map of fingerprint → encrypted group key envelope"
    )


class GroupSendRequest(BaseModel):
    sender_fingerprint: str = Field(..., min_length=8, max_length=128)
    encrypted_blob: str = Field(..., max_length=MAX_MESSAGE_SIZE)
    thread_id: Optional[str] = Field(None, max_length=128)
    signature: str = Field(..., description="Ed25519 signature proving sender key ownership")


def init_group_tables():
    db = get_db()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS groups (
                group_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                creator TEXT NOT NULL REFERENCES identities(fingerprint),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT NOT NULL REFERENCES groups(group_id),
                fingerprint TEXT NOT NULL REFERENCES identities(fingerprint),
                encrypted_key TEXT NOT NULL,
                joined_at TEXT NOT NULL,
                PRIMARY KEY (group_id, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_group_members_fp
                ON group_members(fingerprint);
            CREATE TABLE IF NOT EXISTS group_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id TEXT NOT NULL REFERENCES groups(group_id),
                sender TEXT NOT NULL,
                encrypted_blob TEXT NOT NULL,
                thread_id TEXT,
                sequence INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_group_messages
                ON group_messages(group_id, sequence);
            CREATE INDEX IF NOT EXISTS idx_group_threads
                ON group_messages(group_id, thread_id, sequence);
        """)
        db.close()
    except Exception:
        db.close()


@app.post("/group/create", dependencies=[Depends(require_full_mode)])
async def create_group(req: CreateGroupRequest):
    """Create a group. Creator distributes encrypted group key to each member."""
    init_group_tables()
    db = get_db()
    try:
        # Auth: prove you own the creator key
        if not verify_request_signature(req.creator_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        # Verify all members exist
        all_members = set(req.member_fingerprints) | {req.creator_fingerprint}
        for fp in all_members:
            if not db.execute("SELECT 1 FROM identities WHERE fingerprint = ?", (fp,)).fetchone():
                raise HTTPException(status_code=404, detail=f"Identity {fp} not registered")

        # Verify encrypted keys provided for all members
        for fp in all_members:
            if fp not in req.encrypted_keys:
                raise HTTPException(status_code=400, detail=f"Missing encrypted key for {fp}")

        import secrets
        group_id = secrets.token_hex(16)

        db.execute(
            "INSERT INTO groups (group_id, name, creator, created_at) VALUES (?, ?, ?, ?)",
            (group_id, req.name, req.creator_fingerprint, now_iso())
        )

        for fp in all_members:
            db.execute(
                "INSERT INTO group_members (group_id, fingerprint, encrypted_key, joined_at) VALUES (?, ?, ?, ?)",
                (group_id, fp, json.dumps(req.encrypted_keys[fp]), now_iso())
            )

        audit(db, "group_created", req.creator_fingerprint, f"members={len(all_members)}")   # audit: a count, no group id
        db.commit()
        return {"status": "created", "group_id": group_id, "members": len(all_members)}
    finally:
        db.close()


@app.post("/group/{group_id}/send", dependencies=[Depends(require_full_mode)])
async def send_group_message(group_id: str, req: GroupSendRequest):
    """Send an encrypted message to a group. One ciphertext, all members can decrypt."""
    init_group_tables()
    db = get_db()
    try:
        # Auth: prove you own the sender key
        if not verify_request_signature(req.sender_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        # Verify group exists and sender is member
        group = db.execute("SELECT group_id FROM groups WHERE group_id = ?", (group_id,)).fetchone()
        if not group:
            raise HTTPException(status_code=404, detail="Group not found")

        member = db.execute(
            "SELECT 1 FROM group_members WHERE group_id = ? AND fingerprint = ?",
            (group_id, req.sender_fingerprint)
        ).fetchone()
        if not member:
            raise HTTPException(status_code=403, detail="Not a member of this group")

        # Encryption enforcement
        plaintext_err = reject_plaintext(req.encrypted_blob)
        if plaintext_err:
            audit(db, "group_plaintext_rejected", req.sender_fingerprint)   # audit: no group id
            db.commit()
            raise HTTPException(status_code=400, detail=plaintext_err)

        # Get next sequence number
        last_seq = db.execute(
            "SELECT MAX(sequence) FROM group_messages WHERE group_id = ?", (group_id,)
        ).fetchone()[0]
        next_seq = (last_seq or 0) + 1

        db.execute(
            "INSERT INTO group_messages (group_id, sender, encrypted_blob, thread_id, sequence, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (group_id, req.sender_fingerprint, req.encrypted_blob, req.thread_id, next_seq, now_iso())
        )
        audit(db, "group_message", req.sender_fingerprint, f"seq={next_seq}")   # audit: no group id
        db.commit()
        return {"status": "sent", "group_id": group_id, "sequence": next_seq}
    finally:
        db.close()


@app.get("/group/{group_id}/messages", dependencies=[Depends(require_full_mode)])
async def get_group_messages(
    group_id: str,
    fingerprint: str,
    after_sequence: int = 0,
    thread_id: Optional[str] = None,
    limit: int = 50,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Retrieve group messages. Caller must be a member."""
    init_group_tables()
    db = get_db()
    try:
        # Auth: prove you own this fingerprint
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        member = db.execute(
            "SELECT encrypted_key FROM group_members WHERE group_id = ? AND fingerprint = ?",
            (group_id, fingerprint)
        ).fetchone()
        if not member:
            raise HTTPException(status_code=403, detail="Not a member of this group")

        if thread_id:
            messages = db.execute(
                "SELECT id, sender, encrypted_blob, thread_id, sequence, created_at FROM group_messages WHERE group_id = ? AND thread_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?",
                (group_id, thread_id, after_sequence, limit)
            ).fetchall()
        else:
            messages = db.execute(
                "SELECT id, sender, encrypted_blob, thread_id, sequence, created_at FROM group_messages WHERE group_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?",
                (group_id, after_sequence, limit)
            ).fetchall()

        return {
            "group_id": group_id,
            "encrypted_group_key": json.loads(member["encrypted_key"]),
            "messages": [
                {
                    "id": m["id"],
                    "sender": m["sender"],
                    "encrypted_blob": m["encrypted_blob"],
                    "thread_id": m["thread_id"],
                    "sequence": m["sequence"],
                    "sent_at": m["created_at"],
                }
                for m in messages
            ],
        }
    finally:
        db.close()


@app.get("/group/list/{fingerprint}", dependencies=[Depends(require_full_mode)])
async def list_groups(
    fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """List groups a fingerprint belongs to. Caller must prove ownership."""
    init_group_tables()
    db = get_db()
    try:
        # Auth: prove you own this fingerprint
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")
        groups = db.execute(
            """SELECT g.group_id, g.name, g.creator, g.created_at,
                      (SELECT COUNT(*) FROM group_members WHERE group_id = g.group_id) as member_count
               FROM groups g
               JOIN group_members gm ON g.group_id = gm.group_id
               WHERE gm.fingerprint = ?
               ORDER BY g.created_at DESC""",
            (fingerprint,)
        ).fetchall()
        return {
            "fingerprint": fingerprint,
            "groups": [
                {
                    "group_id": g["group_id"],
                    "name": g["name"],
                    "creator": g["creator"],
                    "members": g["member_count"],
                    "created_at": g["created_at"],
                }
                for g in groups
            ],
        }
    finally:
        db.close()


# ── DH-PSI: Private Set Intersection (Mutual Contact Discovery) ──
#
# Two mutually-connected users can discover shared contacts WITHOUT
# revealing their full contact lists. The satellite relays blinded
# DH values — it never sees plaintext fingerprints or the result.
#
# Protocol (3-step relay):
# 1. Alice POSTs her blinded contact set → satellite stores it
# 2. Bob GETs Alice's blinded set, re-blinds client-side, POSTs back
#    along with his own blinded set
# 3. Alice GETs Bob's re-blinded-of-hers + Bob's blinded set,
#    re-blinds Bob's set client-side, compares → intersection
#
# Session expires after 1 hour. One-time use. Ephemeral keys.
#
# Phase 2: PSI requires both parties to be in each other's allowed_senders list.

PSI_SESSION_TTL = 3600  # 1 hour


class PSIInitiateRequest(BaseModel):
    """Start a PSI session. Initiator sends their blinded contact set."""
    initiator_fingerprint: str = Field(..., min_length=8, max_length=128)
    responder_fingerprint: str = Field(..., min_length=8, max_length=128)
    blinded_set: list[str] = Field(
        ..., min_length=1, max_length=5000,
        description="Base64-encoded blinded contact values: X25519(psi_sk, H(fp)) for each contact"
    )
    signature: str = Field(..., description="Ed25519 signature proving initiator key ownership")


class PSIRespondRequest(BaseModel):
    """Respond to a PSI session. Responder sends their blinded set + re-blinded initiator set."""
    responder_fingerprint: str = Field(..., min_length=8, max_length=128)
    blinded_set: list[str] = Field(
        ..., min_length=1, max_length=5000,
        description="Responder's own blinded contacts"
    )
    reblinded_initiator_set: list[str] = Field(
        ..., min_length=1, max_length=5000,
        description="Initiator's blinded set, re-blinded with responder's PSI key"
    )
    signature: str = Field(..., description="Ed25519 signature proving responder key ownership")


def init_psi_tables():
    db = get_db()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS psi_sessions (
                session_id TEXT PRIMARY KEY,
                initiator TEXT NOT NULL REFERENCES identities(fingerprint),
                responder TEXT NOT NULL REFERENCES identities(fingerprint),
                initiator_blinded TEXT NOT NULL,
                responder_blinded TEXT,
                reblinded_initiator TEXT,
                initiator_response_pub TEXT,   -- PQ-wrap: initiator's ephemeral seal-back key (JSON)
                responder_response_pub TEXT,   -- PQ-wrap: responder's ephemeral seal-back key (JSON)
                status TEXT DEFAULT 'pending',
                created_at TEXT NOT NULL,
                completed_at TEXT,
                UNIQUE(initiator, responder, status)
            );
            CREATE INDEX IF NOT EXISTS idx_psi_responder
                ON psi_sessions(responder, status);
            CREATE INDEX IF NOT EXISTS idx_psi_initiator
                ON psi_sessions(initiator, status);
            -- block≡offline sinkhole ring-buffer: a nothing-reads-it dead table. A blocked/
            -- severed /initiate writes here (NOT psi_sessions) + commits, so it pays the same
            -- fsync as a genuine /initiate (timing parity) while creating NO session a peer can
            -- complete. Fixed slot space + INSERT OR REPLACE => bounded (no growth, no GC needed).
            CREATE TABLE IF NOT EXISTS psi_sinkhole (
                slot INTEGER PRIMARY KEY,
                blob TEXT,
                created_at TEXT
            );
        """)
        # PQ-wrap migration: add the response_pub columns to a PRE-EXISTING table (idempotent;
        # a fresh table already has them from the CREATE above).
        for col in ("initiator_response_pub", "responder_response_pub"):
            try:
                db.execute(f"ALTER TABLE psi_sessions ADD COLUMN {col} TEXT")
            except sqlite3.OperationalError:
                pass  # column already exists
        db.commit()
    except sqlite3.OperationalError:
        pass  # tables already exist
    finally:
        db.close()


_PSI_SINKHOLE_RING = 256  # bounded dead-table size

def _psi_sinkhole_commit(db: sqlite3.Connection, blinded_set=None):
    """block≡offline sinkhole. Mirror a genuine /initiate's write profile (1 DELETE + 3 INSERT
    + 1 commit) into a nothing-reads-it ring-buffer so a blocked/severed initiate is
    TIMING-indistinguishable from a genuine offline-mutual peer (the WAL commit fsync dominates
    /initiate latency: genuine 2.58ms vs no-commit 0.21ms). Creates NO
    psi_sessions row => the peer has no /respond or /blinded path (completion-safe by
    construction) and the responder's /pending never surfaces it. Ring-buffer (fixed slot space +
    INSERT OR REPLACE) stays bounded => zero storage amplification even under sinkhole-ALL."""
    import secrets
    now = now_iso()
    # Same-LENGTH dummy, never the real blinded set: the dead table is unread + ring-overwritten,
    # but we persist zero real blinded data even transiently (defense-in-depth).
    # Same byte-length => identical INSERT size => timing parity unchanged (seal carries).
    blob = "0" * len(json.dumps(blinded_set)) if blinded_set is not None else "{}"
    # 1 DELETE + 3 INSERT + 1 commit — matches genuine's write count; the commit is the parity term.
    db.execute("DELETE FROM psi_sinkhole WHERE slot = ?", (secrets.randbelow(_PSI_SINKHOLE_RING),))
    db.execute("INSERT OR REPLACE INTO psi_sinkhole (slot, blob, created_at) VALUES (?, ?, ?)",
               (secrets.randbelow(_PSI_SINKHOLE_RING), blob, now))   # carries ~blinded_set-sized payload
    db.execute("INSERT OR REPLACE INTO psi_sinkhole (slot, blob, created_at) VALUES (?, ?, ?)",
               (secrets.randbelow(_PSI_SINKHOLE_RING), "{}", now))
    db.execute("INSERT OR REPLACE INTO psi_sinkhole (slot, blob, created_at) VALUES (?, ?, ?)",
               (secrets.randbelow(_PSI_SINKHOLE_RING), "{}", now))
    db.commit()


def _psi_sinkhole_touch(db: sqlite3.Connection):
    """One ring-buffer write with no commit: the stand-in for a write that did not happen, so a request that changed
    nothing still looks like one that did (the caller commits once, as the genuine path does)."""
    import secrets
    db.execute("INSERT OR REPLACE INTO psi_sinkhole (slot, blob, created_at) VALUES (?, ?, ?)",
               (secrets.randbelow(_PSI_SINKHOLE_RING), "{}", now_iso()))


# ── PQ-wrap PSI helpers (single-shell seal-TO-satellite; the satellite READS the blinders) ──────
def _open_psi_sealed(body) -> dict:
    """Open a PQ-wrapped PSI request body (sealed to THIS satellite's key) → inner JSON dict.
    Uniform 400 on any open/parse failure (no oracle — wrong-key/tamper/malformed all collapse)."""
    sat_sec, _pub, sat_fp = load_satellite_keypair(SATELLITE_KEY_PATH)
    pt = open_mailbox_envelope(body, sat_sec, sat_fp)
    if pt is None:
        raise HTTPException(status_code=400, detail="invalid PSI envelope")
    try:
        inner = json.loads(pt.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="invalid PSI envelope payload")
    if not isinstance(inner, dict):
        raise HTTPException(status_code=400, detail="invalid PSI envelope payload")
    return inner


def _valid_response_pub(rp) -> bool:
    """A client ephemeral response_pub = {x25519_pub_b64(32B), mlkem1024_pub_b64(1568B), mailbox_fp}
    whose fp binds the pair (fp == SHA256(x25519||mlkem)). Reject anything else — we seal to it later."""
    import base64
    if not isinstance(rp, dict):
        return False
    try:
        x = base64.b64decode(rp["x25519_pub_b64"], validate=True)
        k = base64.b64decode(rp["mlkem1024_pub_b64"], validate=True)
    except (KeyError, TypeError, ValueError, base64.binascii.Error):
        return False
    if len(x) != 32 or len(k) != 1568:
        return False
    return rp.get("mailbox_fp") == hashlib.sha256(x + k).hexdigest()


def _seal_psi_to(result: dict, response_pub) -> dict:
    """Seal a PSI response to a party's stored ephemeral response_pub. 500 if malformed (it was
    _valid_response_pub-checked on store, so this is a should-never-happen integrity guard)."""
    import base64
    try:
        x_pub = base64.b64decode(response_pub["x25519_pub_b64"], validate=True)
        k_pub = base64.b64decode(response_pub["mlkem1024_pub_b64"], validate=True)
    except (KeyError, TypeError, ValueError, base64.binascii.Error):
        raise HTTPException(status_code=500, detail="malformed stored response_pub")
    return seal_mailbox_envelope(
        json.dumps(result, separators=(",", ":")).encode("utf-8"), x_pub, k_pub
    )


@app.get("/trust/psi/satellite-key", dependencies=[Depends(require_full_mode)])
async def psi_satellite_key():
    """The satellite's OWN routing PUBLIC key, served UNDER /trust/psi/* so it is reachable via the
    EXISTING frontend proxy (app/api/satellite/trust/psi/[...path]) — the client seals PQ-wrap PSI
    requests to this key. IDENTICAL payload to GET /satellite/key (public info only; the secret half
    never leaves the box). Canonical /satellite/key stays for a dedicated FE proxy (fast-follow)."""
    _, pub, fp = load_satellite_keypair(SATELLITE_KEY_PATH)
    return {"alg": MAILBOX_ENV_ALG, "x25519_pk": pub["x25519_pk"],
            "mlkem1024_pk": pub["mlkem1024_pk"], "mailbox_fp": fp}


@app.post("/trust/psi/initiate", dependencies=[Depends(require_trust_routes)])
async def psi_initiate(body: dict):
    """Start a DH-PSI session (PQ-wrapped). The request body is a MailboxEnvelope sealed to THIS
    satellite's key; we open it and the inner carries the existing PSI fields + the initiator's
    ephemeral response_pub (so the result GET can be sealed back). Both parties must be in each
    other's allowed_senders list — you can't discover shared contacts with a stranger.
    """
    init_psi_tables()
    inner = _open_psi_sealed(body)
    try:
        req = PSIInitiateRequest(
            initiator_fingerprint=inner.get("initiator_fingerprint"),
            responder_fingerprint=inner.get("responder_fingerprint"),
            blinded_set=inner.get("blinded_set"),
            signature=inner.get("signature"),
        )
    except Exception:
        raise HTTPException(status_code=400, detail="invalid PSI inner fields")
    response_pub = inner.get("response_pub")
    if not _valid_response_pub(response_pub):
        raise HTTPException(status_code=400, detail="invalid or missing response_pub")
    db = get_db()
    try:
        # Auth: prove you own the initiator key
        if not verify_request_signature(req.initiator_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        # Verify both identities exist
        for fp in [req.initiator_fingerprint, req.responder_fingerprint]:
            if not db.execute("SELECT 1 FROM identities WHERE fingerprint = ?", (fp,)).fetchone():
                raise HTTPException(status_code=404, detail=f"Identity {fp} not registered")

        import secrets

        # ── block≡offline (sinkhole-ALL) ──────────────────────────────────────────────
        # A PSI can't complete for two reasons: the pair is BLOCKED, or they're NOT mutually
        # connected — either never were, OR a severance (untrust / go-private / remove) deleted
        # the allowed_senders rows (#572). The server CANNOT distinguish was-severed from
        # never-mutual (both leave no allowed_senders row and no blocks row), so to make a
        # block/severance indistinguishable from a peer who is simply OFFLINE, EVERY
        # non-completing reason returns the SAME 200-pending shape as a genuine offline-mutual
        # peer whose responder never answers.
        # No psi_sessions row is created => nothing for the blocked peer to /respond or /blinded
        # (completion-safe by construction) and the responder's /pending never surfaces it. A real
        # committed write IS paid (the fsync dominates /initiate latency) so the sinkhole is
        # timing-indistinguishable from the genuine path.
        init_block_table()
        blocked = is_blocked(db, req.initiator_fingerprint, req.responder_fingerprint)
        fwd = db.execute(
            "SELECT 1 FROM allowed_senders WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
            (req.initiator_fingerprint, req.responder_fingerprint)
        ).fetchone()
        rev = db.execute(
            "SELECT 1 FROM allowed_senders WHERE owner_fingerprint = ? AND sender_fingerprint = ?",
            (req.responder_fingerprint, req.initiator_fingerprint)
        ).fetchone()
        mutual = bool(fwd) and bool(rev) and not blocked

        # PSI cooldown runs for BOTH paths so a severed pair with a recent completion returns 429
        # identically to an offline-mutual pair with a recent completion (cooldown-parity).
        PSI_COOLDOWN_SECONDS = 86400  # 24 hours
        cooldown_cutoff = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() - PSI_COOLDOWN_SECONDS, timezone.utc
        ).isoformat()
        recent = db.execute("""
            SELECT session_id, created_at FROM psi_sessions
            WHERE ((initiator = ? AND responder = ?) OR (initiator = ? AND responder = ?))
              AND status IN ('complete', 'responded')
              AND created_at > ?
            ORDER BY created_at DESC LIMIT 1
        """, (req.initiator_fingerprint, req.responder_fingerprint,
              req.responder_fingerprint, req.initiator_fingerprint,
              cooldown_cutoff)).fetchone()
        if recent:
            raise HTTPException(
                status_code=429,
                detail=f"PSI cooldown: you can run PSI with this person once per day. Last session: {recent['created_at']}"
            )

        if not mutual:
            # sinkhole: pay the committed write (timing parity) WITHOUT a real session.
            _psi_sinkhole_commit(db, req.blinded_set)
            return {
                "status": "pending",
                "session_id": secrets.token_hex(16),
                "message": "Blinded set stored. Waiting for responder.",
            }

        # ── genuine mutual path ───────────────────────────────────────────────────────
        # Cancel any existing pending session between these two
        db.execute(
            "DELETE FROM psi_sessions WHERE initiator = ? AND responder = ? AND status = 'pending'",
            (req.initiator_fingerprint, req.responder_fingerprint)
        )
        session_id = secrets.token_hex(16)
        db.execute(
            "INSERT INTO psi_sessions (session_id, initiator, responder, initiator_blinded, initiator_response_pub, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
            (session_id, req.initiator_fingerprint, req.responder_fingerprint,
             json.dumps(req.blinded_set), json.dumps(response_pub), now_iso())
        )
        notification = json.dumps({
            "type": "psi_request",
            "session_id": session_id,
            "from": req.initiator_fingerprint,
            "message": "wants to discover mutual contacts with you",
        })
        db.execute(
            "INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
            (req.responder_fingerprint, "satellite:psi", notification, now_iso())
        )
        audit(db, "psi_initiated", req.initiator_fingerprint,
              f"set_size={len(req.blinded_set)}")   # audit: no responder, no session id
        db.commit()
        return {
            "status": "pending",
            "session_id": session_id,
            "message": "Blinded set stored. Waiting for responder.",
        }
    finally:
        db.close()


@app.get("/trust/psi/pending/{fingerprint}", dependencies=[Depends(require_trust_routes)])
async def psi_pending(
    fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Check for pending PSI requests where this identity is the responder.

    Requires X-Signature: Ed25519(sk, fingerprint:timestamp_minute).
    Only the responder can see their own pending PSI sessions.
    """
    init_psi_tables()
    db = get_db()
    try:
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid or missing X-Signature header")
        # Clean expired sessions first
        cutoff = datetime.now(timezone.utc).timestamp() - PSI_SESSION_TTL
        cutoff_iso = datetime.fromtimestamp(cutoff, timezone.utc).isoformat()
        db.execute(
            "DELETE FROM psi_sessions WHERE status = 'pending' AND created_at < ?",
            (cutoff_iso,)
        )
        db.commit()

        sessions = db.execute(
            "SELECT session_id, initiator, created_at FROM psi_sessions WHERE responder = ? AND status = 'pending' ORDER BY created_at DESC",
            (fingerprint,)
        ).fetchall()

        return {
            "fingerprint": fingerprint,
            "pending_sessions": [
                {
                    "session_id": s["session_id"],
                    "initiator": s["initiator"],
                    "created_at": s["created_at"],
                }
                for s in sessions
            ],
        }
    finally:
        db.close()


@app.post("/trust/psi/session/{session_id}/blinded", dependencies=[Depends(require_trust_routes)])
async def psi_get_blinded(session_id: str, body: dict):
    """Fetch the initiator's blinded set for re-blinding (PQ-wrapped). POST (not GET) because the
    responder registers their ephemeral response_pub HERE — a 1568B ML-KEM pub can't ride a GET
    query — and the response is SEALED to it. Body = MailboxEnvelope sealed to THIS satellite;
    inner = { responder_fingerprint, signature, response_pub }. Only the responder may fetch."""
    init_psi_tables()
    inner = _open_psi_sealed(body)
    fingerprint = inner.get("responder_fingerprint")
    signature = inner.get("signature")
    response_pub = inner.get("response_pub")
    if not isinstance(fingerprint, str) or not isinstance(signature, str):
        raise HTTPException(status_code=400, detail="invalid PSI inner fields")
    if not _valid_response_pub(response_pub):
        raise HTTPException(status_code=400, detail="invalid or missing response_pub")
    db = get_db()
    try:
        # Auth: prove you own this fingerprint (same liveness sig, now carried inside the seal)
        if not verify_request_signature(fingerprint, signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — ownership proof required")

        # Only the responder may fetch the initiator's blinded set. The role check is part of the lookup so that "not
        # your session" and "no such session" are one answer.
        session = db.execute(
            "SELECT * FROM psi_sessions WHERE session_id = ? AND status = 'pending' AND responder = ?",
            (session_id, fingerprint)
        ).fetchone()
        if not session:
            raise HTTPException(status_code=404, detail="PSI session not found or expired")

        # Register the responder's ephemeral response_pub (first session touch) so this response
        # — and any later responder-facing one — can be sealed back. Idempotent (retry re-sets same).
        db.execute(
            "UPDATE psi_sessions SET responder_response_pub = ? WHERE session_id = ?",
            (json.dumps(response_pub), session_id)
        )
        db.commit()

        return _seal_psi_to({
            "session_id": session_id,
            "initiator": session["initiator"],
            "blinded_set": json.loads(session["initiator_blinded"]),
        }, response_pub)
    finally:
        db.close()


@app.post("/trust/psi/session/{session_id}/respond", dependencies=[Depends(require_trust_routes)])
async def psi_respond(session_id: str, body: dict):
    """Submit responder's blinded set + re-blinded initiator set (PQ-wrapped: body is a
    MailboxEnvelope sealed to this satellite; inner carries responder_blinded_set + the
    reblinded initiator set + auth). The responder has fetched the initiator's blinded set
    (POST /blinded), re-blinded it client-side, and generated their own; they submit both here.
    """
    init_psi_tables()
    inner = _open_psi_sealed(body)
    try:
        req = PSIRespondRequest(
            responder_fingerprint=inner.get("responder_fingerprint"),
            blinded_set=inner.get("responder_blinded_set"),
            reblinded_initiator_set=inner.get("reblinded_initiator_set"),
            signature=inner.get("signature"),
        )
    except Exception:
        raise HTTPException(status_code=400, detail="invalid PSI inner fields")
    db = get_db()
    try:
        # Auth: prove you own the responder key
        if not verify_request_signature(req.responder_fingerprint, req.signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — prove you own this key")

        # The designated-responder check is part of the lookup (see /blinded): not-yours and not-there are one answer.
        session = db.execute(
            "SELECT * FROM psi_sessions WHERE session_id = ? AND status = 'pending' AND responder = ?",
            (session_id, req.responder_fingerprint)
        ).fetchone()
        if not session:
            raise HTTPException(status_code=404, detail="PSI session not found or expired")

        # Store responder's data. The first answer wins: the write is conditional on the session still being pending and
        # the lookup above is not relied on to have kept it so; an answer that lost is refused like one to a closed session.
        # OR REPLACE: the table holds one row per (initiator, responder, status). An older run of this pair that was answered
        # and never fetched makes way for this one, in the same statement, so an answer that comes too late removes nothing.
        stored = db.execute(
            """UPDATE OR REPLACE psi_sessions
               SET responder_blinded = ?, reblinded_initiator = ?,
                   status = 'responded', completed_at = ?
               WHERE session_id = ? AND status = 'pending'""",
            (json.dumps(req.blinded_set), json.dumps(req.reblinded_initiator_set),
             now_iso(), session_id)
        )
        if stored.rowcount == 0:
            raise HTTPException(status_code=404, detail="PSI session not found or expired")

        # Notify initiator
        notification = json.dumps({
            "type": "psi_response",
            "session_id": session_id,
            "from": req.responder_fingerprint,
            "message": "PSI response ready — you can now discover mutual contacts",
        })
        db.execute(
            "INSERT INTO messages (recipient, sender_fingerprint, encrypted_blob, created_at) VALUES (?, ?, ?, ?)",
            (session["initiator"], "satellite:psi", notification, now_iso())
        )

        audit(db, "psi_responded", req.responder_fingerprint,
              f"set_size={len(req.blinded_set)}")   # audit: no session id
        db.commit()

        return {
            "status": "responded",
            "session_id": session_id,
            "message": "Response stored. Initiator can now complete the PSI exchange.",
        }
    finally:
        db.close()


@app.get("/trust/psi/session/{session_id}/result", dependencies=[Depends(require_trust_routes)])
async def psi_get_result(
    session_id: str,
    fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Get the PSI result data. Only the initiator can access this.

    Returns the responder's blinded set (for re-blinding) and the
    re-blinded version of the initiator's set (for comparison).
    The actual intersection is computed client-side.
    """
    init_psi_tables()
    db = get_db()
    try:
        # Auth: prove you own this fingerprint
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        session = db.execute(
            "SELECT * FROM psi_sessions WHERE session_id = ? AND status = 'responded'",
            (session_id,)
        ).fetchone()
        if not session:
            raise HTTPException(status_code=404, detail="PSI session not found or not yet responded")

        if session["initiator"] != fingerprint:
            raise HTTPException(status_code=403, detail="Only the initiator can access the result")

        result = {
            "session_id": session_id,
            "responder": session["responder"],
            "responder_blinded_set": json.loads(session["responder_blinded"]),
            "reblinded_initiator_set": json.loads(session["reblinded_initiator"]),
        }

        # PQ-wrap: SEAL the result to the initiator's ephemeral response_pub (registered at initiate).
        irp = session["initiator_response_pub"]
        if not irp:
            raise HTTPException(status_code=409, detail="session has no initiator response key (legacy/pre-PQ-wrap session)")
        sealed = _seal_psi_to(result, json.loads(irp))

        # Mark session complete. Its row stays: the 24 h cooldown reads it. OR REPLACE: the pair's previous finished run, in
        # this direction, makes way for this one; without it every run after the first would end in a server error.
        db.execute(
            "UPDATE OR REPLACE psi_sessions SET status = 'complete' WHERE session_id = ?",
            (session_id,)
        )
        audit(db, "psi_completed", fingerprint)   # audit: no session id
        db.commit()

        return sealed
    finally:
        db.close()


@app.delete("/trust/psi/session/{session_id}")
async def psi_cancel(
    session_id: str,
    fingerprint: str,
    x_signature: Optional[str] = Header(None, alias="X-Signature"),
):
    """Cancel a PSI session. Either party can cancel.

    Idempotent for any caller who proves who they are: the answer is the same 200 {"status": "cancelled"} whether the
    session existed, never existed, or belongs to someone else, so the response does not depend on what the id names.
    The delete is scoped to the caller's own sessions in the one statement, so a non-party deletes nothing.
    A cancel that deleted nothing still pays the same write profile as one that did (one DELETE, one INSERT, one
    commit), the same way the sinkhole mirrors a genuine /initiate.
    """
    init_psi_tables()
    db = get_db()
    try:
        # Auth: prove you own this fingerprint
        if not verify_request_signature(fingerprint, x_signature, db):
            raise HTTPException(status_code=403, detail="Invalid signature — X-Signature header required")

        deleted = db.execute(
            "DELETE FROM psi_sessions WHERE session_id = ? AND (initiator = ? OR responder = ?)",
            (session_id, fingerprint, fingerprint)
        ).rowcount
        if deleted:
            audit(db, "psi_cancelled", fingerprint)   # audit: no session id
        else:
            _psi_sinkhole_touch(db)
        db.commit()

        return {"status": "cancelled", "session_id": session_id}
    finally:
        db.close()


# ── Cleanup ──────────────────────────────────────────────

@app.post("/admin/cleanup")
async def cleanup_old_messages(admin_key: str = Header(None, alias="X-Admin-Key")):
    """Remove retrieved messages older than retention period."""
    expected_key = os.environ.get("SATELLITE_ADMIN_KEY", "")
    if not expected_key or not hmac.compare_digest(admin_key or "", expected_key):
        raise HTTPException(status_code=403, detail="Unauthorized")

    db = get_db()
    try:
        deleted, psi_deleted = _purge_retained(db)
        db.commit()
        _checkpoint_after_purge(db)
        return {"deleted": deleted, "psi_deleted": psi_deleted, "retention_days": RETENTION_DAYS}
    finally:
        db.close()


# ── Retention cleanup: shared by the two admin routes and the scheduled task ─────────────
# The cutoffs are fixed server-side (nothing a caller sends can move them), and the routes and
# the task call the SAME helpers, so a scheduled run can never delete anything a manual run
# wouldn't. The task is OFF unless SATELLITE_CLEANUP_INTERVAL_S > 0 (see _parse_cleanup_interval).

def _purge_unacknowledged(db, now: Optional[datetime] = None) -> int:
    """Delete messages never acknowledged by the recipient's app, older than UNDELIVERED_MSG_TTL."""
    from datetime import timedelta
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(seconds=UNDELIVERED_MSG_TTL_SECONDS)).isoformat()
    count = db.execute(
        "DELETE FROM messages WHERE retrieved = 0 AND created_at < ?",
        (cutoff,)
    ).rowcount
    if count > 0:
        audit(db, "ttl_cleanup", None, f"purged {count} expired messages")
    return count


# Line formats that ever named another person, or carried an id that joins two people, per event, taken from the history of
# every audit() call site in both copies of this file. Matched exactly (case-sensitive event AND details prefix), so a current
# line of the same event ("members=3", "seq=9", or no details) and any other event are never touched.
_AUDIT_NAMING_FORMATS = {
    "allowed_added": ("sender=",), "allowed_removed": ("sender=",), "mutual_contact": ("mutual with ",),
    "plaintext_rejected": ("from=",), "message_queued": ("from=",),
    "handshake_initiated": ("target=",), "handshake_hello_response": ("id=",), "handshake_verify": ("id=",),
    "handshake_trust_established": ("id=",),
    "block": ("blocked=",), "unblock": ("unblocked=",),
    "contact_card_stored": ("recipient=",), "contact_card_revoked": ("recipient=",),
    "group_created": ("group=",), "group_plaintext_rejected": ("group=",), "group_message": ("group=",),
    "psi_completed": ("session=",), "psi_cancelled": ("session=",),
    "psi_initiated": ("session=",), "psi_responded": ("session=",),
    "trust_committed": ("hash=",), "trust_matched": ("hash=", "mutual with "), "trust_revoked": ("hash=",),
    "delegation_issued": ("principal=",), "delegation_revoked": ("cert=",),
}


def _checkpoint_after_purge(db) -> None:
    """Move the purge's pages into the main file and empty the write-ahead log, so deleted lines don't linger there. Never
    fatal: with a reader open the checkpoint is partial and returns no error; the next run finishes it."""
    try:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass


def _purge_audit(db, now: Optional[datetime] = None) -> dict:
    """Delete audit_log rows older than AUDIT_RETENTION_DAYS, old lines that named another person (any age), and finished
    handshakes. Returns counts only."""
    from datetime import timedelta
    now = now or datetime.now(timezone.utc)
    cutoff_iso = (now - timedelta(days=AUDIT_RETENTION_DAYS)).isoformat()
    # datetime() normalises "T"/space separators and a "Z" or "+00:00" suffix; a timestamp it can't read is NULL and is kept.
    aged = db.execute("DELETE FROM audit_log WHERE datetime(timestamp) < datetime(?)", (cutoff_iso,)).rowcount
    naming = 0
    for event, prefixes in _AUDIT_NAMING_FORMATS.items():
        for prefix in prefixes:
            naming += db.execute(
                "DELETE FROM audit_log WHERE event = ? AND substr(details, 1, ?) = ?",
                (event, len(prefix), prefix),
            ).rowcount
    try:
        handshakes = db.execute("DELETE FROM handshakes WHERE state = 'trust_established'").rowcount
        if HANDSHAKE_IDLE_DELETE:
            handshakes += db.execute(
                "DELETE FROM handshakes WHERE state != 'trust_established' AND datetime(updated_at) < datetime(?)", (cutoff_iso,)
            ).rowcount
    except sqlite3.OperationalError:
        handshakes = 0  # table may not exist yet
    return {"audit": aged, "audit_naming": naming, "handshakes": handshakes}


def _purge_retained(db, now: Optional[datetime] = None) -> tuple:
    """Delete collected messages past RETENTION_DAYS and expired PSI sessions. Returns (messages, psi)."""
    now = now or datetime.now(timezone.utc)
    cutoff_iso = datetime.fromtimestamp(now.timestamp() - (RETENTION_DAYS * 86400), timezone.utc).isoformat()
    deleted = db.execute(
        "DELETE FROM messages WHERE retrieved = 1 AND retrieved_at < ?",
        (cutoff_iso,)
    ).rowcount
    psi_cutoff_iso = datetime.fromtimestamp(now.timestamp() - PSI_SESSION_TTL, timezone.utc).isoformat()
    try:
        psi_deleted = db.execute(
            "DELETE FROM psi_sessions WHERE status IN ('complete', 'pending') AND created_at < ?",
            (psi_cutoff_iso,)
        ).rowcount
        # Answered, but the asker never fetched the result: nothing else ends such a row, and it names both people. Its
        # time runs from the answer, so a late answer can still be fetched.
        psi_deleted += db.execute(
            "DELETE FROM psi_sessions WHERE status = 'responded' AND COALESCE(completed_at, created_at) < ?",
            (psi_cutoff_iso,)
        ).rowcount
    except sqlite3.OperationalError:
        psi_deleted = 0  # table may not exist yet
    a = _purge_audit(db, now)
    audit(db, "cleanup", details=f"messages={deleted},psi_sessions={psi_deleted},"
                                 f"audit={a['audit']},audit_naming={a['audit_naming']},handshakes={a['handshakes']}")
    return deleted, psi_deleted


_cleanup_lock = asyncio.Lock()


def _write_cleanup_stamp(stamp: dict) -> None:
    """Dead-man stamp: {ts, ok, counts}. 0600 on the data volume, written atomically. Not served.
    The temp file has a random name and is opened O_EXCL|O_NOFOLLOW, so a planted file or symlink
    can't be followed or reused."""
    import secrets as _secrets
    path = DATA_DIR / CLEANUP_STAMP_NAME
    tmp = DATA_DIR / f".{CLEANUP_STAMP_NAME}.{_secrets.token_hex(8)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(stamp, f)
        os.replace(str(tmp), str(path))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def _run_cleanup_db() -> dict:
    """The DB half of a run, executed in a worker thread (sync sqlite must not block the event loop).
    get_db() is the routes' own connection (same busy timeout), so live writers wait, not fail."""
    db = get_db()
    try:
        unacked = _purge_unacknowledged(db)
        retained, psi = _purge_retained(db)
        db.commit()
        _checkpoint_after_purge(db)
    finally:
        db.close()
    return {"unacknowledged": unacked, "retained": retained, "psi_sessions": psi}


async def run_retention_cleanup() -> dict:
    """One scheduled cleanup run. Single-flight: a run that finds another in progress is skipped.
    Logs counts only; never raises (a failure is logged and stamped ok=false)."""
    if _cleanup_lock.locked():
        return {"skipped": True}
    async with _cleanup_lock:
        ts = datetime.now(timezone.utc).isoformat()
        try:
            counts = await asyncio.to_thread(_run_cleanup_db)
            unacked, retained, psi = counts["unacknowledged"], counts["retained"], counts["psi_sessions"]
            print(f"[satellite] cleanup: deleted {retained} messages past their retention period; "
                  f"deleted {unacked} unacknowledged messages older than {UNDELIVERED_MSG_TTL_DAYS} days; "
                  f"deleted {psi} expired discovery sessions")
            stamp = {"ts": ts, "ok": True, "counts": counts}
        except Exception as e:  # never fatal: the stamp carries the failure to the dead-man check
            print(f"[satellite] cleanup FAILED: {type(e).__name__}")
            stamp = {"ts": ts, "ok": False, "counts": None}
        try:
            await asyncio.to_thread(_write_cleanup_stamp, stamp)
        except Exception as e:
            print(f"[satellite] cleanup stamp write FAILED: {type(e).__name__}")
        return stamp


async def _retention_cleanup_loop(interval_s: int, first_delay_s: float):
    await asyncio.sleep(first_delay_s)
    while True:
        await run_retention_cleanup()
        await asyncio.sleep(interval_s)


# ── #588 mutual-trust beacon ──────────────────────────────
# DARK: off unless BEACON_CENTURION is exactly "1"; when off, neither beacon module is even imported. When on, beacon_routes.mount
# registers the routes only if every precondition holds. A beacon problem must never take the satellite down.
beacon_mount = None
if os.environ.get("BEACON_CENTURION") == "1":
    try:
        import beacon_routes
        beacon_mount = beacon_routes.mount(
            app, DATA_DIR, SATELLITE_MODE,
            lambda request: client_ip_for(request.client.host if request.client else "unknown", request.headers.get("x-forwarded-for")),
        )
    except Exception as e:
        # No detail from the exception: it can carry paths. Which stage failed is enough to start looking.
        print(f"[beacon] NOT mounted: {'import' if isinstance(e, ImportError) else 'mount'}", flush=True)


if __name__ == "__main__":
    import uvicorn
    # access_log=False: linkable ids ride in URL paths; suppress the
    # access log on the direct-run path too, matching the Docker CMD --no-access-log.
    uvicorn.run(app, host="0.0.0.0", port=PORT, access_log=False)
