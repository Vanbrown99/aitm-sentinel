import asyncio
import logging
import time
from urllib.parse import urlsplit

import jwt
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models import User
from app.services.realtime import hub

logger = logging.getLogger(__name__)
router = APIRouter(tags=["Live updates"])

AUTH_TIMEOUT_S = 5
POLICY_VIOLATION, TRY_AGAIN_LATER, TOKEN_EXPIRED = 1008, 1013, 4401


def _origin_allowed(ws: WebSocket) -> bool:
    """Browsers always send Origin. Reject other websites (cross-site WebSocket hijacking); allow the dashboard's own origin."""
    origin = ws.headers.get("origin")
    if origin is None:  # non-browser client: it still has to present a valid token
        return True
    if origin in get_settings().cors_origin_list:
        return True
    return urlsplit(origin).netloc == ws.headers.get("host")


@router.websocket("/ws/live")
async def live(ws: WebSocket, db: Session = Depends(get_db)):
    """Live feed of detections and alerts.

    Protocol: connect, then send {"type":"auth","token":"<JWT>"} within 5 seconds. The token is sent in a message
    (not in the URL) so it never ends up in access logs. The server answers {"type":"ready"} and then pushes
    {"type","at","data"} messages. The connection is closed when the token expires.
    """
    if not _origin_allowed(ws):
        await ws.close(code=POLICY_VIOLATION)
        return
    await ws.accept()

    try:
        hello = await asyncio.wait_for(ws.receive_json(), AUTH_TIMEOUT_S)
        token = hello.get("token") if isinstance(hello, dict) and hello.get("type") == "auth" else None
        if not isinstance(token, str) or len(token) > 4096:
            raise ValueError("bad auth message")
        payload = decode_access_token(token)
        user = db.get(User, int(payload["sub"]))
        if user is None or not user.is_active:
            raise ValueError("unknown user")
        expires_at = float(payload["exp"])
    except (asyncio.TimeoutError, ValueError, KeyError, TypeError, jwt.PyJWTError, WebSocketDisconnect):
        await _safe_close(ws, POLICY_VIOLATION)
        return
    finally:
        db.close()  # the session is not needed once the user is verified

    client = hub.register()
    if client is None:
        await _safe_close(ws, TRY_AGAIN_LATER)
        return

    receiver = asyncio.create_task(_drain_incoming(ws))
    try:
        await ws.send_json({"type": "ready", "user": user.username})
        while not receiver.done():
            remaining = expires_at - time.time()
            if remaining <= 0:
                await _safe_close(ws, TOKEN_EXPIRED)
                return
            try:
                message = await asyncio.wait_for(client.queue.get(), timeout=min(remaining, 15))
            except asyncio.TimeoutError:
                continue
            if client.dropped:
                client.dropped = 0
                await ws.send_json({"type": "resync"})
            await ws.send_json(message)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        receiver.cancel()
        hub.unregister(client)


async def _drain_incoming(ws: WebSocket) -> None:
    """The client sends nothing after authenticating; this notices when it disconnects."""
    try:
        while True:
            await ws.receive_text()
    except Exception:
        return


async def _safe_close(ws: WebSocket, code: int) -> None:
    try:
        await ws.close(code=code)
    except RuntimeError:
        pass
