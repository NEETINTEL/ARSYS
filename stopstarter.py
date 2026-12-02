#!/usr/bin/env python3
"""
YouTube Stream Scheduler with OBS WebSocket 5.x Integration  (v2 re-architecture)

Drop-in compatible with the original layout:
    <script_dir>/passwords/client_secrets.json   (OAuth "installed" client)
    <script_dir>/passwords/passwords.txt         (YOUTUBE_REFRESH_TOKEN / OBS_WEBSOCKET_PORT / OBS_WEBSOCKET_PASSWORD)
    <script_dir>/thumbnails/*.jpg|*.png           (random thumbnail per broadcast; reserve/ subdir ignored)
    <script_dir>/script_files/stopstarter_description.txt

What changed vs v1 (high level):
  * Every HTTP call has a timeout + automatic retry/backoff (no more silent infinite hangs).
  * OAuth tokens are refreshed proactively from `expires_in`, not reactively on 401.
  * Real logging (timestamps) to console + rotating logs/stopstarter.log.
  * No more exit(1): a failed go-live logs CRITICAL and returns to the loop.
  * Robust WebSocket framing: buffered recv-exactly, fragmented frames, ping/pong/close,
    correct 16-bit length boundary, and requestId correlation.
  * ONE persistent liveStream is reused across broadcasts instead of orphaning a new
    stream + RTMP key every cycle.
  * Monitor stream disabled -> broadcasts transition ready->live directly; redundant
    transitions are treated as success.
  * Scheduler: fixed the invalid-second crash, removed the sleep(0) busy-wait, added a
    fired-event dedupe guard, clean SIGTERM/SIGINT shutdown.
"""

import os
import sys
import glob
import json
import time
import uuid
import errno
import base64
import struct
import socket
import random
import hashlib
import logging
import logging.handlers
from datetime import datetime, timedelta, timezone, time as dt_time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Any, Dict

import requests
from requests.adapters import HTTPAdapter

try:  # urllib3 ships with requests; import path differs across versions
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry  # type: ignore

# ============================================================================
# USER CONFIGURATION
# ============================================================================

# New broadcasts are titled "<BROADCAST_NAME><TITLE_SEPARATOR>YYMMDDA" for the
# 00:00 UTC start, "...YYMMDDB" for the 12:00 UTC start, and "...YYMMDD HH:MM"
# for any other start time.
BROADCAST_NAME = "LIVESTREAM"
TITLE_SEPARATOR = " "
# Names your broadcasts had before, so one still running under an old name is
# picked up (and stopped on schedule) at start-up.
PREVIOUS_BROADCAST_NAMES: List[str] = []
# The persistent YouTube stream, the one whose key OBS sends to, is found by
# this title. Changing it later means a new stream and a new key.
STREAM_NAME = "LIVESTREAM"

# Who can see each new broadcast: "public", "unlisted" or "private".
BROADCAST_PRIVACY = "public"

# Schedule sets: (STOP_TIME, START_TIME) in 24-hour UTC, leading zeros.
SCHEDULE_SETS = [
    ("11:56", "12:00"),
    ("23:56", "00:00"),
]

# How close to the event time (seconds) before we fire it.
SCHEDULE_TOLERANCE_SECONDS = 10

# How many seconds before the top of the next minute the STOP event fires.
# (STOP fires at stop_minute:(60 - START_EARLY_SECONDS).)
START_EARLY_SECONDS = 2

# How many seconds before the scheduled start the go-live API call is ISSUED.
# YouTube's "transition to live" takes ~1-2s to complete, so a small lead lands
# the stream on-air at (rather than before) the target time. Set to 0 to go live
# a hair AFTER the target instead; increase if your transition runs slower.
GO_LIVE_LEAD_SECONDS = 2

# YouTube video category ID (25 = News & Politics; 28 = Science & Technology)
YOUTUBE_CATEGORY_ID = "28"

# Re-architecture toggles ----------------------------------------------------
REUSE_STREAM = True            # reuse one persistent liveStream instead of creating new ones
DISABLE_MONITOR_STREAM = True  # go ready->live directly (no testing stage)

# Retries ---------------------------------------------------------------------
# A failed handover (creating or binding the broadcast, starting OBS, or going
# live) is tried again before the next scheduled one: after 1 minute, then 2,
# 4, 8 and so on, never more than RETRY_DELAY_MAX_SECONDS apart.
RETRY_DELAY_MIN_SECONDS = 60
RETRY_DELAY_MAX_SECONDS = 30 * 60
# Go-live attempts in each retry. The scheduled go-live makes 30.
RETRY_GO_LIVE_ATTEMPTS = 5
# No retry starts this close to the next scheduled stop, so a slow retry
# cannot run into the next handover.
RETRY_QUIET_SECONDS = 15 * 60

# Networking -----------------------------------------------------------------
# (connect timeout, read timeout) seconds for every YouTube HTTP request.
HTTP_TIMEOUT = (10, 30)
# Seconds before actual access-token expiry to refresh proactively.
TOKEN_REFRESH_SKEW = 90

RTMP_SERVER_URL = "rtmp://a.rtmp.youtube.com/live2"

# ============================================================================
# FILE PATHS
# ============================================================================

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_SECRETS_FILE = os.path.join(SCRIPT_DIR, "passwords/client_secrets.json")
PASSWORDS_FILE = os.path.join(SCRIPT_DIR, "passwords/passwords.txt")
THUMBNAILS_DIR = os.path.join(SCRIPT_DIR, "thumbnails")
DESCRIPTION_FILE = os.path.join(SCRIPT_DIR, "script_files/stopstarter_description.txt")
LOG_DIR = os.path.join(SCRIPT_DIR, "logs")
# Each broadcast that goes live is noted here (video id, title, when it went
# live), one JSON line each, for anything else that wants to find the VODs.
STREAMS_FILE = os.path.join(LOG_DIR, "streams.jsonl")

# ============================================================================
# LOGGING
# ============================================================================

log = logging.getLogger("stopstarter")


def _setup_logging() -> None:
    log.setLevel(logging.INFO)
    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-7s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    log.addHandler(console)

    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        fileh = logging.handlers.RotatingFileHandler(
            os.path.join(LOG_DIR, "stopstarter.log"),
            maxBytes=2_000_000,
            backupCount=5,
        )
        fileh.setFormatter(fmt)
        log.addHandler(fileh)
    except Exception as exc:  # logging must never crash the app
        log.warning("File logging unavailable (%s); console only", exc)


# ============================================================================
# DATA STRUCTURES
# ============================================================================

@dataclass
class ScheduledEvent:
    """A recurring daily STOP or START event (all times UTC)."""
    event_type: str                 # "STOP" or "START"
    time: dt_time                   # time-of-day this event fires
    original_start_time: dt_time    # the broadcast's scheduled start time

    def next_occurrence(self, from_dt: datetime) -> datetime:
        """Next firing strictly after `from_dt`."""
        today = datetime.combine(from_dt.date(), self.time, timezone.utc)
        return today if today > from_dt else today + timedelta(days=1)


def note_stream(broadcast_id: str, title: str, live_at: float) -> None:
    """Append a live broadcast to STREAMS_FILE. Never lets a failure reach the scheduler."""
    try:
        os.makedirs(os.path.dirname(STREAMS_FILE), exist_ok=True)
        with open(STREAMS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"id": broadcast_id, "title": title, "live_at": live_at}) + "\n")
    except Exception as exc:  # noqa: BLE001 -- only a note, never worth a scheduler crash
        log.warning("Couldn't note broadcast %s: %s", broadcast_id, exc)


def parse_time_string(time_str: str) -> Tuple[int, int]:
    """'11:56' -> (11, 56)."""
    hour_str, minute_str = time_str.split(":")
    return int(hour_str), int(minute_str)


def offset_time(base: dt_time, seconds: int) -> dt_time:
    """Return base time-of-day shifted by `seconds`, rolling over safely.

    Avoids the v1 bug where dt_time(h, m, 60 - START_EARLY_SECONDS) could build an
    invalid second (>= 60) and raise ValueError.
    """
    anchor = datetime(2000, 1, 1, base.hour, base.minute, base.second, tzinfo=timezone.utc)
    return (anchor + timedelta(seconds=seconds)).timetz().replace(tzinfo=None)


# ============================================================================
# PASSWORD MANAGER
# ============================================================================

class PasswordManager:
    """key: value pairs from passwords.txt (# comments and blanks ignored)."""

    def __init__(self, passwords_file: str):
        self.passwords: Dict[str, str] = {}
        self._load(passwords_file)

    def _load(self, path: str) -> None:
        try:
            with open(path, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    self.passwords[key.strip()] = value.strip()
        except FileNotFoundError:
            log.error("passwords file not found: %s", path)
            raise

    def get(self, key: str) -> Optional[str]:
        return self.passwords.get(key)


# ============================================================================
# YOUTUBE API CLIENT
# ============================================================================

class YouTubeError(Exception):
    """Carries the YouTube API error reason so callers can branch on it."""

    def __init__(self, status: int, reason: str, message: str):
        super().__init__(f"HTTP {status} [{reason}] {message}")
        self.status = status
        self.reason = reason
        self.message = message


class YouTubeAPI:
    """YouTube Live API v3 client with token management and a persistent stream."""

    TOKEN_URL = "https://oauth2.googleapis.com/token"
    BASE = "https://www.googleapis.com/youtube/v3"
    UPLOAD = "https://www.googleapis.com/upload/youtube/v3"

    def __init__(self, client_secrets_file: str, refresh_token: str):
        if not refresh_token:
            raise ValueError("YouTube refresh token cannot be empty")

        self.refresh_token = refresh_token
        self.access_token: Optional[str] = None
        self.token_expiry: float = 0.0  # epoch seconds

        self._load_client_secrets(client_secrets_file)
        self.session = self._build_session()

        # Persistent stream state (re-architecture).
        self.stream_id: Optional[str] = None
        self.stream_key: Optional[str] = None

    # -- setup ---------------------------------------------------------------

    def _load_client_secrets(self, path: str) -> None:
        with open(path, "r") as f:
            secrets = json.load(f)
        info = secrets.get("installed", secrets.get("web", {}))
        self.client_id = info["client_id"]
        self.client_secret = info["client_secret"]

    @staticmethod
    def _build_session() -> requests.Session:
        session = requests.Session()
        retry = Retry(
            total=4,
            connect=4,
            read=4,
            backoff_factor=1.5,                       # 0, 1.5, 3, 6s ...
            status_forcelist=(500, 502, 503, 504),    # transient server errors
            allowed_methods=frozenset(["GET", "POST", "PUT"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)
        return session

    # -- auth ----------------------------------------------------------------

    def _refresh_token(self) -> bool:
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": self.refresh_token,
            "grant_type": "refresh_token",
        }
        try:
            resp = self.session.post(self.TOKEN_URL, data=data, timeout=HTTP_TIMEOUT)
            resp.raise_for_status()
            tok = resp.json()
            self.access_token = tok["access_token"]
            self.token_expiry = time.time() + int(tok.get("expires_in", 3600))
            log.info("Refreshed YouTube access token (valid ~%ss)", tok.get("expires_in", "?"))
            return True
        except requests.RequestException as exc:
            log.error("Token refresh failed: %s", exc)
            if getattr(exc, "response", None) is not None:
                log.error("Response: %s", exc.response.text)
            return False

    def _ensure_token(self) -> bool:
        if self.access_token and time.time() < (self.token_expiry - TOKEN_REFRESH_SKEW):
            return True
        return self._refresh_token()

    # -- core request --------------------------------------------------------

    def _request(
        self,
        method: str,
        url: str,
        params: Optional[dict] = None,
        json_body: Optional[dict] = None,
        files: Optional[dict] = None,
        _retry_auth: bool = True,
    ) -> Optional[dict]:
        """Authenticated request. Returns parsed JSON ({} for empty bodies),
        or None on a handled failure. Raises YouTubeError for API errors that
        carry a reason the caller may want to branch on."""
        if not self._ensure_token():
            return None

        headers = {"Authorization": f"Bearer {self.access_token}"}
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        try:
            resp = self.session.request(
                method,
                url,
                headers=headers,
                params=params,
                json=json_body,
                files=files,
                timeout=HTTP_TIMEOUT,
            )
        except requests.RequestException as exc:
            log.error("Network error on %s %s: %s", method, url, exc)
            return None

        if resp.status_code == 401 and _retry_auth:
            log.info("401 received; forcing token refresh and retrying once")
            self.access_token = None
            if self._refresh_token():
                return self._request(method, url, params, json_body, files, _retry_auth=False)
            return None

        if not resp.ok:
            reason, message = self._parse_error(resp)
            raise YouTubeError(resp.status_code, reason, message)

        if not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {}

    @staticmethod
    def _parse_error(resp: requests.Response) -> Tuple[str, str]:
        try:
            err = resp.json().get("error", {})
            message = err.get("message", resp.text)
            errors = err.get("errors") or []
            reason = errors[0].get("reason", "") if errors else err.get("status", "")
            return reason, message
        except ValueError:
            return "", resp.text

    def _safe(self, *args, **kwargs) -> Optional[dict]:
        """_request wrapper that logs YouTubeError and returns None (for callers
        that don't need the reason)."""
        try:
            return self._request(*args, **kwargs)
        except YouTubeError as exc:
            log.error("YouTube API error: %s", exc)
            return None

    # -- broadcasts ----------------------------------------------------------

    def list_live_broadcasts(self) -> List[dict]:
        resp = self._safe("GET", f"{self.BASE}/liveBroadcasts",
                           params={"part": "id,snippet,status", "mine": "true",
                                   "maxResults": "50"})
        return resp.get("items", []) if resp else []

    def find_managed_broadcast(self) -> Optional[dict]:
        """Find an active broadcast with our name (or an earlier one) to adopt on startup."""
        for b in self.list_live_broadcasts():
            title = b.get("snippet", {}).get("title", "")
            status = b.get("status", {}).get("lifeCycleStatus", "")
            ours = any(name in title for name in [BROADCAST_NAME] + PREVIOUS_BROADCAST_NAMES)
            if ours and status in ("created", "ready", "testing", "live"):
                log.info("Adopting existing broadcast '%s' (%s) id=%s", title, status, b["id"])
                return b
        return None

    def _load_description(self) -> str:
        try:
            with open(DESCRIPTION_FILE, "r") as f:
                return f.read()
        except FileNotFoundError:
            log.warning("Description file missing: %s", DESCRIPTION_FILE)
            return "Live stream"

    def create_broadcast(self, title: str, start_time: datetime,
                         category_id: str = YOUTUBE_CATEGORY_ID) -> Optional[str]:
        """Create a broadcast and set its description and thumbnail.

        Binding the stream is a separate step (bind_persistent_stream), so a
        broadcast whose bind fails is kept and bound on a retry, not created again.
        """
        content_details = {
            "enableAutoStart": False,
            "enableAutoStop": False,
            "enableDvr": True,
            "recordFromStart": True,
            "startWithSlate": False,
        }
        if DISABLE_MONITOR_STREAM:
            content_details["monitorStream"] = {"enableMonitorStream": False}

        body = {
            "snippet": {
                "title": title,
                "scheduledStartTime": start_time.isoformat(),
                "categoryId": category_id,
            },
            "status": {
                "privacyStatus": BROADCAST_PRIVACY,
                "selfDeclaredMadeForKids": False,
            },
            "contentDetails": content_details,
        }
        resp = self._safe("POST", f"{self.BASE}/liveBroadcasts",
                          params={"part": "snippet,status,contentDetails"}, json_body=body)
        if not resp:
            return None

        broadcast_id = resp["id"]
        log.info("Created broadcast '%s' id=%s", title, broadcast_id)

        # The broadcast exists now, so nothing below may lose its id: a lost id
        # means the next try creates a second broadcast.
        try:
            self._update_metadata(broadcast_id, title, start_time.isoformat(), self._load_description())
        except Exception as exc:  # noqa: BLE001 -- e.g. a description file that won't decode
            log.error("Description update failed: %s", exc)
        try:
            self._upload_random_thumbnail(broadcast_id)
        except Exception as exc:  # noqa: BLE001 -- e.g. a thumbnail file that can't be read
            log.error("Thumbnail upload failed: %s", exc)
        return broadcast_id

    def find_upcoming_broadcast(self, title: str) -> Optional[str]:
        """Id of an upcoming (created or ready) broadcast with exactly this title, if any."""
        resp = self._safe("GET", f"{self.BASE}/liveBroadcasts",
                          params={"part": "id,snippet", "broadcastStatus": "upcoming",
                                  "maxResults": "50"})
        for b in (resp or {}).get("items", []):
            if b.get("snippet", {}).get("title") == title:
                return b["id"]
        return None

    def bind_persistent_stream(self, broadcast_id: str) -> bool:
        """Bind the persistent stream to a broadcast, finding or creating the stream first."""
        if not self.ensure_stream():
            log.error("No stream available to bind")
            return False
        return self.bind_stream(broadcast_id, self.stream_id)

    def _update_metadata(self, broadcast_id: str, title: str,
                         scheduled_start: str, description: str) -> None:
        body = {
            "id": broadcast_id,
            "snippet": {
                "title": title,
                "scheduledStartTime": scheduled_start,
                "description": description,
            },
        }
        resp = self._safe("PUT", f"{self.BASE}/liveBroadcasts",
                          params={"part": "snippet", "id": broadcast_id}, json_body=body)
        log.info("Description %s", "updated" if resp else "update FAILED")

    def _upload_random_thumbnail(self, broadcast_id: str) -> bool:
        files = []
        for ext in ("*.jpg", "*.jpeg", "*.png"):
            files.extend(glob.glob(os.path.join(THUMBNAILS_DIR, ext)))
        if not files:
            log.warning("No thumbnails in %s", THUMBNAILS_DIR)
            return False

        path = random.choice(files)
        log.info("Thumbnail: %s", os.path.basename(path))
        if not self._ensure_token():
            return False
        try:
            with open(path, "rb") as f:
                resp = self.session.post(
                    f"{self.UPLOAD}/thumbnails/set",
                    headers={"Authorization": f"Bearer {self.access_token}"},
                    params={"videoId": broadcast_id},
                    files={"file": f},
                    timeout=HTTP_TIMEOUT,
                )
            resp.raise_for_status()
            log.info("Thumbnail uploaded")
            return True
        except requests.RequestException as exc:
            log.error("Thumbnail upload failed: %s", exc)
            return False

    def end_broadcast(self, broadcast_id: str) -> bool:
        return self.transition(broadcast_id, "complete")

    def transition(self, broadcast_id: str, target: str) -> bool:
        """Transition a broadcast. redundantTransition counts as success."""
        try:
            resp = self._request(
                "POST", f"{self.BASE}/liveBroadcasts/transition",
                params={"part": "status", "broadcastStatus": target, "id": broadcast_id},
            )
            if resp is not None:
                log.info("Transitioned broadcast %s -> %s", broadcast_id, target)
                return True
            return False
        except YouTubeError as exc:
            if exc.reason == "redundantTransition":
                log.info("Broadcast %s already in/at %s (redundant)", broadcast_id, target)
                return True
            log.error("Transition %s -> %s failed: %s", broadcast_id, target, exc)
            return False

    def get_broadcast_status(self, broadcast_id: str) -> Optional[str]:
        resp = self._safe("GET", f"{self.BASE}/liveBroadcasts",
                          params={"part": "status", "id": broadcast_id})
        items = resp.get("items", []) if resp else []
        return items[0]["status"]["lifeCycleStatus"] if items else None

    # -- streams (persistent) ------------------------------------------------

    def list_streams(self) -> List[dict]:
        resp = self._safe("GET", f"{self.BASE}/liveStreams",
                          params={"part": "id,snippet,cdn,status", "mine": "true",
                                  "maxResults": "50"})
        return resp.get("items", []) if resp else []

    def ensure_stream(self) -> bool:
        """Make sure self.stream_id/key point at a usable liveStream.

        Reuses an existing stream titled STREAM_NAME when REUSE_STREAM is on;
        otherwise (or if none found) creates a fresh one.
        """
        if self.stream_id and self.stream_key:
            return True

        if REUSE_STREAM:
            for s in self.list_streams():
                if s.get("snippet", {}).get("title") == STREAM_NAME:
                    self.stream_id = s["id"]
                    self.stream_key = s["cdn"]["ingestionInfo"]["streamName"]
                    log.info("Reusing persistent stream id=%s", self.stream_id)
                    return True

        return self._create_stream(STREAM_NAME)

    def _create_stream(self, title: str) -> bool:
        body = {
            "snippet": {"title": title},
            "cdn": {"frameRate": "variable", "ingestionType": "rtmp",
                    "resolution": "variable"},
        }
        resp = self._safe("POST", f"{self.BASE}/liveStreams",
                          params={"part": "snippet,cdn"}, json_body=body)
        if not resp:
            log.error("Failed to create stream")
            return False
        self.stream_id = resp["id"]
        self.stream_key = resp["cdn"]["ingestionInfo"]["streamName"]
        log.info("Created stream '%s' id=%s", title, self.stream_id)
        return True

    def bind_stream(self, broadcast_id: str, stream_id: str) -> bool:
        resp = self._safe("POST", f"{self.BASE}/liveBroadcasts/bind",
                          params={"part": "id,contentDetails", "id": broadcast_id,
                                  "streamId": stream_id})
        if resp:
            log.info("Bound stream %s -> broadcast %s", stream_id, broadcast_id)
            return True
        log.error("Failed to bind stream to broadcast")
        return False

    def wait_for_stream_active(self, stream_id: str, max_wait: int = 240) -> bool:
        log.info("Waiting for stream %s to go active...", stream_id)
        deadline = time.time() + max_wait
        attempt = 0
        while time.time() < deadline:
            attempt += 1
            resp = self._safe("GET", f"{self.BASE}/liveStreams",
                              params={"part": "status", "id": stream_id})
            items = resp.get("items", []) if resp else []
            status = items[0].get("status", {}).get("streamStatus") if items else None
            log.info("Stream status: %s (attempt %d)", status, attempt)
            if status == "active":
                return True
            time.sleep(10)
        log.error("Stream not active within %ss", max_wait)
        return False


# ============================================================================
# OBS WEBSOCKET 5.x CLIENT
# ============================================================================

class OBSWebSocket:
    """Minimal, robust OBS WebSocket 5.x client (no external deps)."""

    OP_HELLO = 0
    OP_IDENTIFY = 1
    OP_IDENTIFIED = 2
    OP_REQUEST = 6
    OP_REQUEST_RESPONSE = 7
    OP_EVENT = 5

    def __init__(self, host: str = "localhost", port: Optional[int] = None, password: str = ""):
        self.host = host
        self.port = int(port) if port is not None else None
        self.password = password or ""
        self.socket: Optional[socket.socket] = None
        self.authenticated = False
        self._recv_buf = b""
        self._message = b""               # a message arriving in several frames

    # -- error classification ------------------------------------------------

    @staticmethod
    def _is_conn_error(exc: Exception) -> bool:
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return True
        if isinstance(exc, OSError) and getattr(exc, "errno", None) in (
            errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN, errno.ESHUTDOWN,
        ):
            return True
        return False

    # -- connect / handshake -------------------------------------------------

    def connect(self) -> bool:
        self.close()
        self._recv_buf = b""
        self._message = b""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(10)
            self.socket.connect((self.host, self.port))

            key = base64.b64encode(bytes(random.randint(0, 255) for _ in range(16))).decode()
            handshake = (
                "GET / HTTP/1.1\r\n"
                f"Host: {self.host}:{self.port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            self.socket.sendall(handshake.encode())

            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = self.socket.recv(1024)
                if not chunk:
                    break
                resp += chunk
            resp, _, leftover = resp.partition(b"\r\n\r\n")
            if b"101 Switching Protocols" not in resp:
                raise ConnectionError(f"WebSocket handshake failed: {resp[:120]!r}")
            self._recv_buf = leftover     # OBS's Hello can share a read with the reply

            hello = self._receive_json(timeout=10)
            if not hello or hello.get("op") != self.OP_HELLO:
                raise ConnectionError("No Hello from OBS")

            ident = {"op": self.OP_IDENTIFY, "d": {"rpcVersion": 1}}
            auth = hello.get("d", {}).get("authentication")
            if auth and self.password:
                secret = base64.b64encode(
                    hashlib.sha256((self.password + auth["salt"]).encode()).digest()
                ).decode()
                ident["d"]["authentication"] = base64.b64encode(
                    hashlib.sha256((secret + auth["challenge"]).encode()).digest()
                ).decode()
            self._send_json(ident)

            identified = self._receive_json(timeout=10)
            if identified and identified.get("op") == self.OP_IDENTIFIED:
                self.authenticated = True
                log.info("Connected to OBS WebSocket")
                return True
            log.error("OBS did not send Identified (got %s)", identified)
            return False
        except Exception as exc:
            log.error("OBS connect error: %s", exc)
            self.authenticated = False
            return False

    # -- framing -------------------------------------------------------------

    def _fill(self, n: int) -> None:
        """Read until the buffer holds at least n bytes, or raise. Nothing is
        taken out here, so a timeout part-way through a frame loses nothing."""
        while len(self._recv_buf) < n:
            chunk = self.socket.recv(4096)
            if not chunk:
                raise ConnectionError("socket closed by peer")
            self._recv_buf += chunk

    def _read_frame(self) -> Optional[Tuple[bool, int, bytes]]:
        """Read one WebSocket frame -> (final, opcode, payload). None on close."""
        self._fill(2)
        b0, b1 = self._recv_buf[0], self._recv_buf[1]
        final = (b0 & 0x80) != 0
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        length = b1 & 0x7F
        head = 2
        if length == 126:
            self._fill(4)
            length = struct.unpack(">H", self._recv_buf[2:4])[0]
            head = 4
        elif length == 127:
            self._fill(10)
            length = struct.unpack(">Q", self._recv_buf[2:10])[0]
            head = 10
        start = head + (4 if masked else 0)
        self._fill(start + length)
        payload = self._recv_buf[start:start + length]
        if masked:
            mask = self._recv_buf[head:start]
            payload = bytes(p ^ mask[i % 4] for i, p in enumerate(payload))
        self._recv_buf = self._recv_buf[start + length:]

        if opcode == 0x8:          # close
            return None
        if opcode == 0x9:          # ping -> pong
            self._send_frame(0xA, payload)
        return (final, opcode, payload)

    def _receive_json(self, timeout: float = 5.0) -> Optional[dict]:
        """Return the next text-frame JSON message, or None on timeout/close."""
        try:
            self.socket.settimeout(timeout)
            deadline = time.time() + timeout
            while time.time() < deadline:
                frame = self._read_frame()
                if frame is None:                 # close
                    self.authenticated = False
                    return None
                final, opcode, payload = frame
                if opcode in (0x9, 0xA):           # ping/pong -> keep waiting
                    continue
                if opcode in (0x0, 0x1, 0x2):      # continuation / text / binary
                    self._message += payload
                    if not final:                  # more frames of this message to come
                        continue
                    message, self._message = self._message, b""
                    try:
                        return json.loads(message.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        return None
            return None
        except socket.timeout:
            return None
        except Exception as exc:
            # Any other socket error (a reset, or a socket closed on our side)
            # means the connection is gone. Saying so stops callers waiting on it.
            if self._is_conn_error(exc) or isinstance(exc, (OSError, AttributeError)):
                self.authenticated = False
            return None

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        frame = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            frame.append(n | 0x80)
        elif n < 65536:                            # correct 16-bit boundary
            frame.append(126 | 0x80)
            frame.extend(struct.pack(">H", n))
        else:
            frame.append(127 | 0x80)
            frame.extend(struct.pack(">Q", n))
        mask = bytes(random.randint(0, 255) for _ in range(4))
        frame.extend(mask)
        frame.extend(payload[i] ^ mask[i % 4] for i in range(n))
        self.socket.sendall(bytes(frame))

    def _send_json(self, obj: dict) -> None:
        self._send_frame(0x1, json.dumps(obj).encode("utf-8"))

    # -- requests ------------------------------------------------------------

    def send_request(self, request_type: str, request_data: Optional[dict] = None,
                     expect_response: bool = True, max_retries: int = 3) -> bool:
        if not self.authenticated:
            log.error("Not authenticated to OBS")
            return False

        for attempt in range(1, max_retries + 1):
            try:
                request_id = uuid.uuid4().hex
                msg = {"op": self.OP_REQUEST,
                       "d": {"requestType": request_type, "requestId": request_id}}
                if request_data:
                    msg["d"]["requestData"] = request_data
                self._send_json(msg)

                if not expect_response:
                    log.info("OBS command sent (fire-and-forget): %s", request_type)
                    time.sleep(0.2)
                    return True

                resp = self._await_response(request_id, timeout=10)
                if resp is None:
                    log.warning("No matching response for %s (attempt %d/%d)",
                                request_type, attempt, max_retries)
                else:
                    status = resp.get("d", {}).get("requestStatus", {})
                    if status.get("result"):
                        log.info("OBS %s OK%s", request_type,
                                 f" (attempt {attempt})" if attempt > 1 else "")
                        return True
                    code = status.get("code", "UNKNOWN")
                    log.error("OBS %s failed: %s (code %s)",
                              request_type, status.get("comment", ""), code)
                    if code in (600, 601, 602):    # don't retry hard errors
                        return False
            except Exception as exc:
                if self._is_conn_error(exc):
                    log.warning("OBS connection error during %s: %s", request_type, exc)
                    self.authenticated = False
                else:
                    log.error("Error during %s: %s", request_type, exc)

            if not self.authenticated and attempt < max_retries:
                log.info("Reconnecting to OBS...")
                self.connect()
            if attempt < max_retries:
                time.sleep(2)

        log.error("All %d attempts failed for: %s", max_retries, request_type)
        return False

    def _await_response(self, request_id: str, timeout: float) -> Optional[dict]:
        """Wait for the RequestResponse matching request_id (ignore events)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = self._receive_json(timeout=max(0.1, deadline - time.time()))
            if not resp:
                if not self.authenticated:
                    return None
                continue
            if resp.get("op") == self.OP_REQUEST_RESPONSE:
                if resp.get("d", {}).get("requestId") == request_id:
                    return resp
                continue                          # stale response, keep waiting
            # events (op 5) and anything else: ignore
        return None

    # -- high-level ops ------------------------------------------------------

    def start_streaming(self) -> bool:
        return self.send_request("StartStream", expect_response=True)

    def stop_streaming(self) -> bool:
        """Fire-and-forget stop; OBS frequently drops the socket mid-stop."""
        try:
            self._send_json({"op": self.OP_REQUEST,
                             "d": {"requestType": "StopStream",
                                   "requestId": uuid.uuid4().hex}})
            log.info("OBS command sent: StopStream")
            time.sleep(0.5)
            return True
        except Exception as exc:
            if self._is_conn_error(exc):
                log.info("OBS closed connection during StopStream (expected)")
                self.authenticated = False
                return True
            log.error("Error during StopStream: %s", exc)
            return False

    def set_stream_settings(self, stream_key: str, server_url: str = RTMP_SERVER_URL) -> bool:
        return self.send_request("SetStreamServiceSettings", {
            "streamServiceType": "rtmp_custom",
            "streamServiceSettings": {"server": server_url, "key": stream_key},
        })

    def is_streaming(self) -> bool:
        if not self.authenticated:
            return False
        try:
            request_id = uuid.uuid4().hex
            self._send_json({"op": self.OP_REQUEST,
                             "d": {"requestType": "GetStreamStatus",
                                   "requestId": request_id}})
            resp = self._await_response(request_id, timeout=5)
            if resp:
                return bool(resp.get("d", {}).get("responseData", {}).get("outputActive", False))
            return False
        except Exception as exc:
            if self._is_conn_error(exc):
                self.authenticated = False
            return False

    def close(self) -> None:
        if self.socket:
            try:
                self.socket.close()
            except Exception:
                pass
            finally:
                self.socket = None
                self.authenticated = False


# ============================================================================
# STREAM SCHEDULER
# ============================================================================

class StreamScheduler:
    """Coordinates OBS + YouTube around the daily STOP/START schedule."""

    def __init__(self):
        self.passwords = PasswordManager(PASSWORDS_FILE)

        refresh_token = self.passwords.get("YOUTUBE_REFRESH_TOKEN")
        if not refresh_token:
            raise ValueError("YOUTUBE_REFRESH_TOKEN not found in passwords.txt")
        obs_port = self.passwords.get("OBS_WEBSOCKET_PORT")
        if not obs_port:
            raise ValueError("OBS_WEBSOCKET_PORT not found in passwords.txt")

        self.category_id = YOUTUBE_CATEGORY_ID
        self.youtube = YouTubeAPI(CLIENT_SECRETS_FILE, refresh_token)
        self.obs = OBSWebSocket(
            password=self.passwords.get("OBS_WEBSOCKET_PASSWORD") or "",
            port=int(obs_port),
        )

        self.events = self._build_events()

        self.current_broadcast_id: Optional[str] = None
        self.next_broadcast_id: Optional[str] = None
        self._last_fired_key: Optional[str] = None   # dedupe guard

        # The slot being handed over to: set at STOP, cleared once it goes live
        # or the next STOP replaces it. Until then a failed step is retried.
        self.next_start: Optional[datetime] = None
        self.next_broadcast_title = ""
        self.next_create_tried = False   # a create was sent for this slot
        self.next_bound = False          # persistent stream bound to next_broadcast_id
        self.setup_done = False          # broadcast bound and OBS started
        self.go_live_tried = False       # a go-live was tried since the setup
        self.retry_at: Optional[datetime] = None
        self.retry_delay = RETRY_DELAY_MIN_SECONDS

    # -- schedule ------------------------------------------------------------

    def _build_events(self) -> List[ScheduledEvent]:
        events: List[ScheduledEvent] = []
        for stop_str, start_str in SCHEDULE_SETS:
            sh, sm = parse_time_string(stop_str)
            bh, bm = parse_time_string(start_str)
            start_time = dt_time(bh, bm, 0)
            # STOP fires near the end of the stop minute (safe rollover).
            actual_stop = offset_time(dt_time(sh, sm, 0), 60 - START_EARLY_SECONDS)
            events.append(ScheduledEvent("STOP", actual_stop, start_time))
            events.append(ScheduledEvent("START", start_time, start_time))
        return events

    def next_event(self, now: datetime) -> Tuple[Optional[ScheduledEvent], Optional[datetime]]:
        if not self.events:
            return None, None
        soonest = min(((e, e.next_occurrence(now)) for e in self.events), key=lambda x: x[1])
        return soonest

    # -- connections ---------------------------------------------------------

    def ensure_obs(self) -> bool:
        if self.obs.authenticated:
            return True
        log.info("Connecting to OBS...")
        for attempt in range(1, 4):
            if self.obs.connect():
                return True
            if attempt < 3:
                log.warning("OBS connect attempt %d failed; retrying in 3s", attempt)
                time.sleep(3)
        log.error("Failed to connect to OBS")
        return False

    def wait_for_obs(self) -> None:
        """At start, wait for OBS to open rather than give up, so the script
        can be launched before OBS. Checks its WebSocket port every 5 s, saying
        so once a minute."""
        waited = 0
        while True:
            try:
                socket.create_connection((self.obs.host, self.obs.port), timeout=2).close()
                return
            except OSError:
                if waited % 60 == 0:
                    log.info("Waiting for OBS to open (WebSocket %s:%s)...", self.obs.host, self.obs.port)
                time.sleep(5)
                waited += 5

    def initialize(self) -> bool:
        log.info("Initializing scheduler...")
        self.wait_for_obs()
        if not self.ensure_obs():
            return False
        # Pre-provision the persistent stream so the first cycle is fast.
        self.youtube.ensure_stream()
        adopted = self.youtube.find_managed_broadcast()
        if adopted:
            self.current_broadcast_id = adopted["id"]
            log.info("Managing broadcast %s", self.current_broadcast_id)
            snippet = adopted.get("snippet", {})
            if adopted.get("status", {}).get("lifeCycleStatus") == "live" and snippet.get("actualStartTime"):
                try:
                    live_at = datetime.fromisoformat(snippet["actualStartTime"].replace("Z", "+00:00")).timestamp()
                    note_stream(adopted["id"], snippet.get("title", ""), live_at)
                except ValueError:
                    pass
        else:
            log.info("No existing broadcast to manage")
        return True

    # -- stop side -----------------------------------------------------------

    def wait_for_obs_stop(self, max_wait: int = 30, interval: int = 2) -> None:
        log.info("Verifying OBS has stopped...")
        deadline = time.time() + max_wait
        while time.time() < deadline:
            if not self.ensure_obs():
                log.warning("Can't verify OBS; assuming stopped")
                return
            try:
                if self.obs.is_streaming():
                    log.info("OBS still streaming; waiting...")
                    time.sleep(interval)
                else:
                    log.info("OBS has stopped streaming")
                    return
            except Exception as exc:
                log.warning("Error checking OBS status (%s); assuming stopped", exc)
                return
        log.warning("OBS-stop wait timed out; proceeding")

    def stop_current_stream(self) -> None:
        log.info("== STOP: tearing down current stream ==")
        self.obs.stop_streaming()
        if self.current_broadcast_id:
            if self.youtube.end_broadcast(self.current_broadcast_id):
                self.current_broadcast_id = None
            else:
                log.warning("Failed to end YouTube broadcast %s", self.current_broadcast_id)
        self.wait_for_obs_stop()

    # -- start side ----------------------------------------------------------

    def start_obs_with_key(self, stream_key: str) -> bool:
        if not self.ensure_obs():
            return False
        # OBS refuses new stream settings while it is streaming, which it can
        # still be if the stop at STOP did not take.
        if self.obs.is_streaming():
            log.warning("OBS is still streaming; stopping it before setting the key")
            self.obs.stop_streaming()
            self.wait_for_obs_stop()
            if not self.ensure_obs():
                return False
        if not self.obs.set_stream_settings(stream_key):
            log.error("Failed to set OBS stream key")
            return False
        if not self.obs.start_streaming():
            log.error("Failed to start OBS streaming")
            return False
        log.info("OBS streaming started")
        return True

    def create_next_stream(self, target_start: dt_time) -> bool:
        """At STOP: record the slot that starts at target_start, then prepare it.
        The slot is kept until it goes live or the next STOP, so a failure here
        is retried rather than waiting for the next scheduled handover."""
        if self.next_broadcast_id:
            log.warning("Broadcast '%s' id=%s was never taken live; it stays on the "
                        "channel as upcoming until deleted by hand",
                        self.next_broadcast_title, self.next_broadcast_id)

        now = datetime.now(timezone.utc)
        next_start = datetime.combine(now.date(), target_start, timezone.utc)
        if next_start <= now:
            next_start += timedelta(days=1)

        date_str = next_start.strftime("%y%m%d")
        if next_start.hour == 0 and next_start.minute == 0:
            title = f"{BROADCAST_NAME}{TITLE_SEPARATOR}{date_str}A"
        elif next_start.hour == 12 and next_start.minute == 0:
            title = f"{BROADCAST_NAME}{TITLE_SEPARATOR}{date_str}B"
        else:
            title = f"{BROADCAST_NAME}{TITLE_SEPARATOR}{date_str} {next_start.hour:02d}:{next_start.minute:02d}"

        self.next_start = next_start
        self.next_broadcast_title = title
        self.next_broadcast_id = None
        self.next_create_tried = False
        self.next_bound = False
        self.setup_done = False
        self._reset_retry()
        return self._attempt_setup()

    def prepare_next_broadcast(self) -> bool:
        """Create the slot's broadcast, bind the stream to it and start OBS.

        Safe to call again after a failure: a broadcast already created for
        this slot is reused, and a bind that already worked is not repeated.
        """
        if not self.next_broadcast_id and self.next_create_tried:
            # An earlier try may have created it and then lost the reply.
            self.next_broadcast_id = self.youtube.find_upcoming_broadcast(self.next_broadcast_title)
            if self.next_broadcast_id:
                log.info("Found broadcast %s from an earlier try", self.next_broadcast_id)

        if not self.next_broadcast_id:
            # A retry can run after the slot's start time. YouTube only takes a
            # scheduled start in the future, so keep the slot's title but
            # schedule it a minute ahead.
            self.next_create_tried = True
            now = datetime.now(timezone.utc)
            scheduled = max(self.next_start, now + timedelta(minutes=1))
            log.info("Creating next broadcast: %s", self.next_broadcast_title)
            self.next_broadcast_id = self.youtube.create_broadcast(
                self.next_broadcast_title, scheduled, self.category_id)
            if not self.next_broadcast_id:
                log.error("Failed to create next broadcast")
                return False
        elif not self.next_bound:
            log.info("Reusing broadcast %s, created earlier for this slot",
                     self.next_broadcast_id)

        if not self.next_bound:
            if not self.youtube.bind_persistent_stream(self.next_broadcast_id):
                return False
            self.next_bound = True

        if self.youtube.stream_key and not self.start_obs_with_key(self.youtube.stream_key):
            log.error("Failed to start OBS with stream key")
            return False

        log.info("Next broadcast ready for %s", self.next_start.strftime("%Y-%m-%d %H:%M:%S UTC"))
        return True

    # -- retries -------------------------------------------------------------

    def _schedule_retry(self) -> None:
        self.retry_at = datetime.now(timezone.utc) + timedelta(seconds=self.retry_delay)
        log.warning("Handover for '%s' failed; retrying at %s",
                    self.next_broadcast_title, self.retry_at.strftime("%H:%M:%S UTC"))
        self.retry_delay = min(self.retry_delay * 2, RETRY_DELAY_MAX_SECONDS)

    def _reset_retry(self) -> None:
        self.retry_at = None
        self.retry_delay = RETRY_DELAY_MIN_SECONDS

    def _attempt_setup(self) -> bool:
        try:
            self.setup_done = self.prepare_next_broadcast()
        except Exception as exc:  # noqa: BLE001 -- a failure here is retried
            log.exception("Error preparing next broadcast: %s", exc)
            self.setup_done = False
        if self.setup_done:
            self.go_live_tried = False
            self._reset_retry()
            # A setup that finished once START's firing window had opened can
            # miss START (the loop only looks ahead), so hand it to the retry
            # path, which goes live straight away.
            now = datetime.now(timezone.utc)
            if now >= self.next_start - timedelta(seconds=SCHEDULE_TOLERANCE_SECONDS):
                self.retry_at = now
        else:
            self._schedule_retry()
        return self.setup_done

    def _attempt_go_live(self, attempts: int, target_time: Optional[datetime] = None) -> bool:
        self.go_live_tried = True
        try:
            live = self.start_next_stream(target_time=target_time, attempts=attempts)
        except Exception as exc:  # noqa: BLE001 -- a failure here is retried
            log.exception("Error going live: %s", exc)
            live = False
        if live:
            self.next_start = None
            self.next_bound = False
            self.setup_done = False
            self._reset_retry()
        else:
            self._schedule_retry()
        return live

    def _end_unended_broadcast(self) -> None:
        """End a broadcast that failed to end at STOP, so it does not run on
        past 12 hours. Tried at each retry and before each go-live."""
        if self.current_broadcast_id:
            log.info("Ending broadcast %s, which did not end at STOP", self.current_broadcast_id)
            if self.youtube.end_broadcast(self.current_broadcast_id):
                self.current_broadcast_id = None

    def _next_stop(self, now: datetime) -> Optional[datetime]:
        stops = [e.next_occurrence(now) for e in self.events if e.event_type == "STOP"]
        return min(stops) if stops else None

    def retry_handover(self) -> None:
        """Try the failed part of the handover again: set-up first if that is
        what failed, then going live once the slot's start time has come."""
        now = datetime.now(timezone.utc)
        next_stop = self._next_stop(now)
        if next_stop and (next_stop - now).total_seconds() < RETRY_QUIET_SECONDS:
            log.error("Next stop at %s is too close to retry '%s'; leaving it to that handover",
                      next_stop.strftime("%H:%M:%S UTC"), self.next_broadcast_title)
            self._reset_retry()
            return

        log.info("Retrying handover for '%s'", self.next_broadcast_title)
        self._end_unended_broadcast()
        if not self.setup_done and not self._attempt_setup():
            return

        lead = timedelta(seconds=SCHEDULE_TOLERANCE_SECONDS)
        if datetime.now(timezone.utc) < self.next_start - lead:
            return                        # the START event will take it live

        # The START event has passed or is about to; go live from here and mark
        # that START as done so it does not fire a second time.
        self._last_fired_key = self._fire_key("START", self.next_start)
        # After a failed go-live, check OBS is still sending. Not before one:
        # OBS was started moments ago, and reads as not streaming while it connects.
        if self.go_live_tried and self.ensure_obs() and not self.obs.is_streaming():
            log.warning("OBS is not streaming; starting it again")
            if not self.start_obs_with_key(self.youtube.stream_key):
                self._schedule_retry()
                return
        self._attempt_go_live(RETRY_GO_LIVE_ATTEMPTS, target_time=self.next_start)

    def start_next_stream(self, target_time: Optional[datetime] = None,
                          attempts: int = 30) -> bool:
        if not self.next_broadcast_id:
            log.warning("No next broadcast to start")
            return False

        self._end_unended_broadcast()

        stream_id = self.youtube.stream_id
        if not (stream_id and self.youtube.wait_for_stream_active(stream_id)):
            log.error("Cannot go live: stream not active")
            return False

        status = self.youtube.get_broadcast_status(self.next_broadcast_id)
        # With the monitor stream enabled we must pass through 'testing' first.
        if status == "ready" and not DISABLE_MONITOR_STREAM:
            log.info("Transitioning to testing...")
            if not self.youtube.transition(self.next_broadcast_id, "testing"):
                log.error("Failed to transition to testing")
                return False
            time.sleep(10)

        # Hold until the exact target so the go-live lands on-time, not early.
        if target_time is not None:
            go_live_at = target_time - timedelta(seconds=GO_LIVE_LEAD_SECONDS)
            wait = (go_live_at - datetime.now(timezone.utc)).total_seconds()
            if wait > 0:
                log.info("Stream ready; holding %.1fs to go live at %s",
                         wait, target_time.strftime("%H:%M:%S UTC"))
                time.sleep(wait)
            else:
                log.info("Past go-live lead by %.1fs; going live immediately", -wait)

        for attempt in range(1, attempts + 1):
            log.info("Going live (attempt %d/%d)", attempt, attempts)
            if self.youtube.transition(self.next_broadcast_id, "live"):
                note_stream(self.next_broadcast_id, self.next_broadcast_title, time.time())
                if self.current_broadcast_id:
                    log.error("Broadcast %s could not be ended; end it by hand in YouTube Studio",
                              self.current_broadcast_id)
                self.current_broadcast_id = self.next_broadcast_id
                self.next_broadcast_id = None
                log.info("*** STREAM IS LIVE ***")
                return True
            if attempt < attempts:
                time.sleep(10)

        # v1 called exit(1) here; instead we log and let the loop survive.
        log.critical("Unable to transition to live after %d attempts", attempts)
        return False

    # -- main loop -----------------------------------------------------------

    def _fire_key(self, event_type: str, when: datetime) -> str:
        return f"{event_type}@{when.strftime('%Y-%m-%dT%H:%M')}"

    # Longest single idle sleep. Bounds clock-drift exposure and gives a
    # heartbeat log line ~twice an hour, while keeping wake-ups minimal.
    MAX_IDLE_SLEEP = 30 * 60

    def run(self) -> None:
        log.info("Scheduler running with %d daily sets:", len(SCHEDULE_SETS))
        for i, (stop_s, start_s) in enumerate(SCHEDULE_SETS, 1):
            log.info("  SET %d: %s -> %s UTC", i, stop_s, start_s)
        log.info("Tolerance=%ss, early=%ss, go-live lead=%ss, reuse_stream=%s, monitor_disabled=%s",
                 SCHEDULE_TOLERANCE_SECONDS, START_EARLY_SECONDS, GO_LIVE_LEAD_SECONDS,
                 REUSE_STREAM, DISABLE_MONITOR_STREAM)

        # One sleep per loop, sized to land right at the firing window -- no
        # per-second polling. Close the terminal window to stop the script;
        # the live stream is unaffected (OBS runs independently).
        while True:
            try:
                now = datetime.now(timezone.utc)
                if self.next_start and self.retry_at and now >= self.retry_at:
                    self.retry_handover()
                    continue

                event, when = self.next_event(now)
                if not event:
                    log.warning("No scheduled events")
                    time.sleep(60)
                    continue

                seconds = (when - now).total_seconds()

                if seconds > SCHEDULE_TOLERANCE_SECONDS:
                    nap = min(seconds - SCHEDULE_TOLERANCE_SECONDS, self.MAX_IDLE_SLEEP)
                    if self.retry_at:                       # wake for a pending retry
                        nap = min(nap, max(0.0, (self.retry_at - now).total_seconds()))
                    if nap >= 60:
                        log.info("Next event %s in %s - sleeping %.0fs",
                                 event.event_type,
                                 when.strftime("%H:%M:%S UTC"), nap)
                    time.sleep(nap)
                    continue

                # Within the firing window.
                key = self._fire_key(event.event_type, when)
                if key == self._last_fired_key:
                    time.sleep(SCHEDULE_TOLERANCE_SECONDS)   # let the minute pass
                    continue
                self._last_fired_key = key

                if event.event_type == "STOP":
                    self.stop_current_stream()
                    self.create_next_stream(event.original_start_time)
                elif self.next_start is None:
                    log.warning("START fired but no broadcast was prepared")
                elif self.setup_done or self._attempt_setup():
                    self._attempt_go_live(attempts=30, target_time=when)
            except Exception as exc:
                log.exception("Unexpected error in main loop: %s", exc)
                time.sleep(5)


# ============================================================================
# MAIN
# ============================================================================

def main() -> None:
    _setup_logging()
    log.info("=" * 60)
    log.info("24/7 Automated Livestream Relay (v2)")
    log.info("Python3 + OBS WebSocket 5.x + YouTube API v3")
    log.info("=" * 60)

    scheduler: Optional[StreamScheduler] = None

    # No custom signal handling: closing the terminal window (SIGHUP) terminates
    # the process, and Ctrl-C raises KeyboardInterrupt below. Neither stops the
    # live stream -- OBS keeps streaming and the broadcast stays live.
    try:
        scheduler = StreamScheduler()
        if not scheduler.initialize():
            log.error("Initialization failed")
            return
        scheduler.run()
    except KeyboardInterrupt:
        log.info("Interrupted; exiting (stream left running)")
    except Exception as exc:
        log.exception("Fatal error: %s", exc)
        raise
    finally:
        if scheduler and scheduler.obs:
            scheduler.obs.close()


if __name__ == "__main__":
    main()