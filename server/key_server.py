import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

DB_PATH = os.getenv("KEY_SERVER_DB", "license_keys.db")
ADMIN_TOKEN = os.getenv("KEY_SERVER_ADMIN_TOKEN", "change-me-admin-secret")
SIGNING_SECRET = os.getenv("KEY_SERVER_SIGNING_SECRET", "change-me-hmac-secret").encode("utf-8")


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS license_keys (
                key_code TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                max_devices INTEGER NOT NULL DEFAULT 1,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_bindings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_code TEXT NOT NULL,
                device_id TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                UNIQUE(key_code, device_id),
                FOREIGN KEY(key_code) REFERENCES license_keys(key_code) ON DELETE CASCADE
            )
            """
        )


def generate_key_code(prefix: str = "AXM") -> str:
    raw = secrets.token_hex(8).upper()
    parts = [raw[i : i + 4] for i in range(0, len(raw), 4)]
    return f"{prefix}-{'-'.join(parts)}"


def sign_payload(payload: str) -> str:
    return hmac.new(SIGNING_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def require_admin(x_admin_token: str = Header(..., alias="X-Admin-Token")) -> None:
    if not hmac.compare_digest(x_admin_token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid admin token")


class CreateKeyRequest(BaseModel):
    label: str = Field(default="", max_length=120)
    max_devices: int = Field(default=1, ge=1, le=1000)
    ttl_seconds: int = Field(default=86400, ge=10, le=315360000)
    prefix: str = Field(default="AXM", min_length=2, max_length=10)


class VerifyKeyRequest(BaseModel):
    key_code: str = Field(..., min_length=4, max_length=64)
    device_id: str = Field(..., min_length=3, max_length=128)


class RevokeKeyRequest(BaseModel):
    key_code: str = Field(..., min_length=4, max_length=64)


app = FastAPI(title="Axiom License Key Server", version="1.0.0")


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.post("/admin/keys/create", dependencies=[Depends(require_admin)])
def create_key(req: CreateKeyRequest):
    now = int(time.time())
    expires_at = now + req.ttl_seconds
    key_code = generate_key_code(req.prefix.upper())

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO license_keys (key_code, label, max_devices, expires_at, revoked, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (key_code, req.label, req.max_devices, expires_at, now),
        )

    return {
        "ok": True,
        "key_code": key_code,
        "label": req.label,
        "max_devices": req.max_devices,
        "expires_at": expires_at,
        "ttl_seconds": req.ttl_seconds,
    }


@app.post("/admin/keys/revoke", dependencies=[Depends(require_admin)])
def revoke_key(req: RevokeKeyRequest):
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE license_keys SET revoked = 1 WHERE key_code = ?",
            (req.key_code.strip().upper(),),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Key not found")

    return {"ok": True, "key_code": req.key_code.strip().upper(), "revoked": True}


@app.get("/admin/keys/{key_code}", dependencies=[Depends(require_admin)])
def inspect_key(key_code: str):
    code = key_code.strip().upper()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM license_keys WHERE key_code = ?", (code,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key not found")
        devices = conn.execute(
            "SELECT device_id, first_seen, last_seen FROM device_bindings WHERE key_code = ?",
            (code,),
        ).fetchall()

    return {
        "key": dict(row),
        "active_devices": [dict(d) for d in devices],
    }


@app.post("/v1/verify")
def verify_key(req: VerifyKeyRequest):
    now = int(time.time())
    code = req.key_code.strip().upper()
    dev_id = req.device_id.strip()

    with get_db() as conn:
        row = conn.execute("SELECT * FROM license_keys WHERE key_code = ?", (code,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Key does not exist")

        if row["revoked"]:
            raise HTTPException(status_code=403, detail="Key has been revoked")

        if now >= row["expires_at"]:
            raise HTTPException(status_code=403, detail="Key has expired")

        existing = conn.execute(
            "SELECT id FROM device_bindings WHERE key_code = ? AND device_id = ?",
            (code, dev_id),
        ).fetchone()

        if existing:
            conn.execute(
                "UPDATE device_bindings SET last_seen = ? WHERE id = ?",
                (now, existing["id"]),
            )
        else:
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM device_bindings WHERE key_code = ?",
                (code,),
            ).fetchone()
            bound_count = int(count_row["cnt"]) if count_row else 0
            if bound_count >= row["max_devices"]:
                raise HTTPException(status_code=403, detail="Device limit reached")

            conn.execute(
                """
                INSERT INTO device_bindings (key_code, device_id, first_seen, last_seen)
                VALUES (?, ?, ?, ?)
                """,
                (code, dev_id, now, now),
            )

    raw_token = f"{code}:{dev_id}:{row['expires_at']}:{now}"
    signature = sign_payload(raw_token)

    return {
        "valid": True,
        "key_code": code,
        "device_id": dev_id,
        "expires_at": row["expires_at"],
        "remaining_seconds": max(0, row["expires_at"] - now),
        "server_time": now,
        "signature": signature,
    }


@app.get("/health")
def health():
    return {"status": "ok", "ts": int(time.time())}
