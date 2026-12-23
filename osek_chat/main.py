from datetime import datetime
from pathlib import Path
import hashlib
import os
import secrets
import sqlite3
from typing import Dict, List, Optional, Set

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import db

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
UPLOADS_DIR = BASE_DIR / "uploads"
DB_PATH = BASE_DIR / "osek.db"

STATIC_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Ósek")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/uploads", StaticFiles(directory=str(UPLOADS_DIR)), name="uploads")

TOKENS: Dict[str, int] = {}
ONLINE_SOCKETS: Dict[int, Set[WebSocket]] = {}


def now_str() -> str:
    return datetime.now().strftime("%H:%M")


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return secrets.compare_digest(check, digest)


def normalize_username(u: str) -> str:
    return u.strip().lstrip("@").lower()


def get_conn() -> sqlite3.Connection:
    if hasattr(db, "get_conn"):
        conn = db.get_conn()
    else:
        conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema() -> None:
    if hasattr(db, "init_db"):
        db.init_db()
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                about TEXT DEFAULT '',
                avatar_url TEXT DEFAULT ''
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                contact_id INTEGER NOT NULL,
                UNIQUE(user_id, contact_id)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user1_id INTEGER NOT NULL,
                user2_id INTEGER NOT NULL,
                UNIQUE(user1_id, user2_id)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL,
                kind TEXT NOT NULL DEFAULT 'text',
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


@app.on_event("startup")
def on_startup() -> None:
    ensure_schema()


def get_user_by_token(token: Optional[str]) -> sqlite3.Row:
    if not token or token not in TOKENS:
        raise HTTPException(status_code=401, detail="Avtorizatsiya talab qilinadi")
    user_id = TOKENS[token]
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Foydalanuvchi topilmadi")
        return row
    finally:
        conn.close()


def current_user(authorization: Optional[str] = Header(default=None)) -> sqlite3.Row:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Token noto'g'ri")
    token = authorization.split(" ", 1)[1].strip()
    return get_user_by_token(token)


class RegisterIn(BaseModel):
    name: str
    username: str
    password: str


class LoginIn(BaseModel):
    username: str
    password: str


class ProfileIn(BaseModel):
    name: str
    about: str = ""


class ContactIn(BaseModel):
    username: str


class StartConvIn(BaseModel):
    peer_id: int


@app.get("/")
def home() -> FileResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="index.html topilmadi")
    return FileResponse(index_file)


@app.post("/api/register")
def register(payload: RegisterIn) -> dict:
    ensure_schema()
    name = payload.name.strip()
    username = normalize_username(payload.username)
    password = payload.password

    if not name or not username or len(password) < 4:
        raise HTTPException(status_code=400, detail="Ism, @username va kamida 4 belgili parol kiriting")

    conn = get_conn()
    try:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="Bu username allaqachon band")

        pw_hash = hash_password(password)
        cur = conn.execute(
            "INSERT INTO users (name, username, password_hash, about, avatar_url) VALUES (?, ?, ?, '', '')",
            (name, username, pw_hash),
        )
        conn.commit()
        user_id = cur.lastrowid
    finally:
        conn.close()

    token = secrets.token_hex(24)
    TOKENS[token] = user_id
    return {"token": token, "user_id": user_id}


@app.post("/api/login")
def login(payload: LoginIn) -> dict:
    ensure_schema()
    username = normalize_username(payload.username)
    conn = get_conn()
    try:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Username yoki parol noto'g'ri")
        user_id = user["id"]
    finally:
        conn.close()

    token = secrets.token_hex(24)
    TOKENS[token] = user_id
    return {"token": token, "user_id": user_id}


@app.get("/api/me")
def get_me(user: sqlite3.Row = Depends(current_user)) -> dict:
    return {
        "id": user["id"],
        "name": user["name"],
        "username": user["username"],
        "about": user["about"] or "",
        "avatar_url": user["avatar_url"] or "",
    }


@app.put("/api/me")
def update_me(payload: ProfileIn, user: sqlite3.Row = Depends(current_user)) -> dict:
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Ism bo'sh bo'lmasligi kerak")
    conn = get_conn()
    try:
        conn.execute(
            "UPDATE users SET name = ?, about = ? WHERE id = ?",
            (name, payload.about.strip(), user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True}


@app.get("/api/contacts")
def list_contacts(user: sqlite3.Row = Depends(current_user)) -> List[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.name, u.username, u.avatar_url
            FROM contacts c
            JOIN users u ON u.id = c.contact_id
            WHERE c.user_id = ?
            ORDER BY u.name COLLATE NOCASE
            """,
            (user["id"],),
        ).fetchall()
    finally:
        conn.close()

    return [
        {
            "id": r["id"],
            "name": r["name"],
            "username": r["username"],
            "avatar_url": r["avatar_url"] or "",
            "online": r["id"] in ONLINE_SOCKETS and len(ONLINE_SOCKETS[r["id"]]) > 0,
        }
        for r in rows
    ]


@app.post("/api/contacts")
def add_contact(payload: ContactIn, user: sqlite3.Row = Depends(current_user)) -> dict:
    username = normalize_username(payload.username)
    if not username:
        raise HTTPException(status_code=400, detail="Username kiriting")

    conn = get_conn()
    try:
        target = conn.execute("SELECT id, name, username, avatar_url FROM users WHERE username = ?", (username,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Bunday foydalanuvchi topilmadi")
        if target["id"] == user["id"]:
            raise HTTPException(status_code=400, detail="O'zingizni kontaktga qo'sha olmaysiz")

        conn.execute(
            "INSERT OR IGNORE INTO contacts (user_id, contact_id) VALUES (?, ?)",
            (user["id"], target["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "id": target["id"],
        "name": target["name"],
        "username": target["username"],
        "avatar_url": target["avatar_url"] or "",
    }


@app.post("/api/conversations/start")
def start_conversation(payload: StartConvIn, user: sqlite3.Row = Depends(current_user)) -> dict:
    peer_id = payload.peer_id
    if peer_id == user["id"]:
        raise HTTPException(status_code=400, detail="O'zingiz bilan suhbat ochib bo'lmaydi")

    u1, u2 = sorted([user["id"], peer_id])
    conn = get_conn()
    try:
        peer = conn.execute("SELECT id FROM users WHERE id = ?", (peer_id,)).fetchone()
        if not peer:
            raise HTTPException(status_code=404, detail="Foydalanuvchi topilmadi")

        row = conn.execute(
            "SELECT id FROM conversations WHERE user1_id = ? AND user2_id = ?",
            (u1, u2),
        ).fetchone()
        if row:
            conv_id = row["id"]
        else:
            cur = conn.execute(
                "INSERT INTO conversations (user1_id, user2_id) VALUES (?, ?)",
                (u1, u2),
            )
            conn.commit()
            conv_id = cur.lastrowid
    finally:
        conn.close()

    return {"conversation_id": conv_id}


@app.get("/api/conversations")
def list_conversations(user: sqlite3.Row = Depends(current_user)) -> List[dict]:
    uid = user["id"]
    conn = get_conn()
    try:
        convs = conn.execute(
            """
            SELECT c.id,
                   CASE WHEN c.user1_id = ? THEN c.user2_id ELSE c.user1_id END AS peer_id,
                   u.name AS peer_name,
                   u.username AS peer_username,
                   u.avatar_url AS peer_avatar
            FROM conversations c
            JOIN users u ON u.id = CASE WHEN c.user1_id = ? THEN c.user2_id ELSE c.user1_id END
            WHERE c.user1_id = ? OR c.user2_id = ?
            ORDER BY c.id DESC
            """,
            (uid, uid, uid, uid),
        ).fetchall()

        result = []
        for c in convs:
            last_msg = conn.execute(
                """
                SELECT kind, content, created_at
                FROM messages
                WHERE conversation_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (c["id"],),
            ).fetchone()
            peer_id = c["peer_id"]
            result.append(
                {
                    "id": c["id"],
                    "peer_id": peer_id,
                    "peer_name": c["peer_name"],
                    "peer_username": c["peer_username"],
                    "peer_avatar": c["peer_avatar"] or "",
                    "online": peer_id in ONLINE_SOCKETS and len(ONLINE_SOCKETS[peer_id]) > 0,
                    "last_kind": last_msg["kind"] if last_msg else "",
                    "last_content": last_msg["content"] if last_msg else "",
                    "last_time": last_msg["created_at"] if last_msg else "",
                }
            )
        return result
    finally:
        conn.close()


@app.get("/api/conversations/{conv_id}/messages")
def get_messages(conv_id: int, user: sqlite3.Row = Depends(current_user)) -> List[dict]:
    conn = get_conn()
    try:
        conv = conn.execute(
            "SELECT id FROM conversations WHERE id = ? AND (user1_id = ? OR user2_id = ?)",
            (conv_id, user["id"], user["id"]),
        ).fetchone()
        if not conv:
            raise HTTPException(status_code=404, detail="Suhbat topilmadi")

        rows = conn.execute(
            """
            SELECT id, conversation_id, sender_id, kind, content, created_at
            FROM messages
            WHERE conversation_id = ?
            ORDER BY id ASC
            """,
            (conv_id,),
        ).fetchall()
    finally:
        conn.close()

    return [dict(r) for r in rows]


@app.post("/api/upload")
async def upload_file(
    kind: str = Query(default="image"),
    file: UploadFile = File(...),
    user: sqlite3.Row = Depends(current_user),
) -> dict:
    ext = os.path.splitext(file.filename or "")[1].lower()
    if ext not in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        ext = ".jpg"

    filename = f"{user['id']}_{secrets.token_hex(8)}{ext}"
    dest = UPLOADS_DIR / filename
    data = await file.read()
    if len(data) > 8 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Rasm hajmi 8 MB dan katta")

    dest.write_bytes(data)
    url = f"/uploads/{filename}"

    if kind == "avatar":
        conn = get_conn()
        try:
            conn.execute("UPDATE users SET avatar_url = ? WHERE id = ?", (url, user["id"]))
            conn.commit()
        finally:
            conn.close()

    return {"url": url}


async def send_to_user(user_id: int, payload: dict) -> None:
    sockets = list(ONLINE_SOCKETS.get(user_id, set()))
    dead: List[WebSocket] = []
    for ws in sockets:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        ONLINE_SOCKETS.get(user_id, set()).discard(ws)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = Query(default="")) -> None:
    try:
        user = get_user_by_token(token)
    except HTTPException:
        await websocket.close(code=1008)
        return

    uid = user["id"]
    await websocket.accept()
    ONLINE_SOCKETS.setdefault(uid, set()).add(websocket)

    try:
        while True:
            data = await websocket.receive_json()
            conv_id = data.get("conversation_id")
            kind = data.get("kind", "text")
            content = (data.get("content") or "").strip()
            if not conv_id or not content:
                continue

            conn = get_conn()
            try:
                conv = conn.execute(
                    "SELECT user1_id, user2_id FROM conversations WHERE id = ? AND (user1_id = ? OR user2_id = ?)",
                    (conv_id, uid, uid),
                ).fetchone()
                if not conv:
                    continue

                created_at = now_str()
                cur = conn.execute(
                    """
                    INSERT INTO messages (conversation_id, sender_id, kind, content, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (conv_id, uid, kind, content, created_at),
                )
                conn.commit()
                msg_id = cur.lastrowid
                peer_id = conv["user2_id"] if conv["user1_id"] == uid else conv["user1_id"]
            finally:
                conn.close()

            payload = {
                "type": "message",
                "id": msg_id,
                "conversation_id": conv_id,
                "sender_id": uid,
                "kind": kind,
                "content": content,
                "created_at": created_at,
            }
            await send_to_user(uid, payload)
            if peer_id != uid:
                await send_to_user(peer_id, payload)
    except WebSocketDisconnect:
        pass
    finally:
        ONLINE_SOCKETS.get(uid, set()).discard(websocket)