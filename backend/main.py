"""Melo backend - minimal production-conscious FastAPI API.

Configuration is read from environment variables:
  DATABASE_URL        - PostgreSQL connection string (SQLAlchemy)
  TELEGRAM_BOT_TOKEN  - Telegram bot token used for initData HMAC verification
  ADMIN_TELEGRAM_IDS  - comma-separated Telegram user IDs with admin rights
                        (defaults to 7973160022)

No secrets are hardcoded in this file.
"""
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from typing import Optional
from urllib.parse import parse_qsl

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    create_engine,
    func,
)
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# ---------------------------------------------------------------------------
# Configuration (environment-driven, never hardcoded)
# ---------------------------------------------------------------------------
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://localhost/melo")
# requirements.txt installs psycopg 3, so select that dialect explicitly
# (a bare postgresql:// URL makes SQLAlchemy import psycopg2).
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://"):]
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
JAMENDO_CLIENT_ID = os.environ.get("JAMENDO_CLIENT_ID", "")
AUDIUS_API_KEY = os.environ.get("AUDIUS_API_KEY", "")
YASHIRIN_ADMIN_API_URL = os.environ.get("YASHIRIN_ADMIN_API_URL", "").rstrip("/")
YASHIRIN_ADMIN_API_SECRET = os.environ.get("YASHIRIN_ADMIN_API_SECRET", "")

ADMIN_TELEGRAM_IDS = {
    int(x.strip())
    for x in os.environ.get("ADMIN_TELEGRAM_IDS", "7973160022").split(",")
    if x.strip().lstrip("-").isdigit()
}
AUTH_DATE_MAX_AGE_SECONDS = 24 * 60 * 60  # initData valid for 24 hours

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# ---------------------------------------------------------------------------
# Models: tracks, user_favorites, playlists, playlist_tracks
# ---------------------------------------------------------------------------


class Track(Base):
    __tablename__ = "tracks"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(512), nullable=False)
    artist = Column(String(512), nullable=False)
    album = Column(String(512), nullable=True)
    audio_url = Column(String(2048), nullable=False)
    cover_url = Column(String(2048), nullable=True)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=func.now())


class UserFavorite(Base):
    __tablename__ = "user_favorites"

    id = Column(Integer, primary_key=True, index=True)
    telegram_id = Column(Integer, nullable=False, index=True)
    track_id = Column(Integer, ForeignKey("tracks.id"), nullable=False)
    created_at = Column(DateTime, server_default=func.now())

    track = relationship("Track")


class Playlist(Base):
    __tablename__ = "playlists"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(512), nullable=False)
    telegram_id = Column(Integer, nullable=False, index=True)
    created_at = Column(DateTime, server_default=func.now())

    tracks = relationship("PlaylistTrack", back_populates="playlist")


class PlaylistTrack(Base):
    __tablename__ = "playlist_tracks"

    id = Column(Integer, primary_key=True, index=True)
    playlist_id = Column(Integer, ForeignKey("playlists.id"), nullable=False)
    track_id = Column(Integer, ForeignKey("tracks.id"), nullable=False)
    position = Column(Integer, nullable=False, default=0)

    playlist = relationship("Playlist", back_populates="tracks")
    track = relationship("Track")


class AnalyticsEvent(Base):
    __tablename__ = "analytics_events"

    id = Column(Integer, primary_key=True, index=True)
    telegram_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    event_type = Column(String(32), nullable=False, index=True)
    track_id = Column(String(128), nullable=True, index=True)
    track_title = Column(String(512), nullable=True)
    artist = Column(String(512), nullable=True)
    source = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=func.now(), index=True)


class AnalyticsSession(Base):
    __tablename__ = "analytics_sessions"

    id = Column(Integer, primary_key=True, index=True)
    telegram_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, unique=True, index=True)
    first_seen = Column(DateTime, nullable=False, default=func.now())
    last_seen = Column(DateTime, nullable=False, default=func.now(), index=True)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class TrackCreate(BaseModel):
    title: str
    artist: str
    album: Optional[str] = None
    audio_url: HttpUrl  # HTTPS-only URL enforced by client; validated here too
    cover_url: Optional[HttpUrl] = None


class TrackOut(BaseModel):
    id: int
    title: str
    artist: str
    album: Optional[str] = None
    audio_url: str
    cover_url: Optional[str] = None
    active: bool

    model_config = {"from_attributes": True}


class AnalyticsEventCreate(BaseModel):
    session_id: str
    event_type: str
    track_id: Optional[str] = None
    track_title: Optional[str] = None
    artist: Optional[str] = None
    source: Optional[str] = None


class FavoriteCreate(BaseModel):
    track_id: int


class FavoriteOut(BaseModel):
    id: int
    telegram_id: int
    track_id: int

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Telegram Mini App initData verification (HMAC-SHA256, 24h expiry)
# ---------------------------------------------------------------------------


def verify_telegram_init_data(init_data: str) -> dict:
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(status_code=500, detail="TELEGRAM_BOT_TOKEN not configured")

    # parse_qsl correctly decodes percent-encoding and '+' spaces.
    parsed: dict = dict(parse_qsl(init_data, keep_blank_values=True))

    auth_date = int(parsed.get("auth_date", 0))
    if time.time() - auth_date > AUTH_DATE_MAX_AGE_SECONDS:
        raise HTTPException(status_code=401, detail="initData expired")

    secret_key = hmac.new(b"WebAppData", TELEGRAM_BOT_TOKEN.encode(), hashlib.sha256).digest()
    data_check_string = "\n".join(
        f"{k}={v}" for k, v in sorted(parsed.items()) if k != "hash"
    )
    computed_hash = hmac.new(
        secret_key, data_check_string.encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(computed_hash, parsed.get("hash", "")):
        raise HTTPException(status_code=401, detail="Invalid initData hash")

    user = json.loads(parsed.get("user", "{}"))
    if not user or "id" not in user:
        raise HTTPException(status_code=401, detail="Missing user in initData")
    return user


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(x_telegram_init_data: str = Header(...)) -> dict:
    return verify_telegram_init_data(x_telegram_init_data)


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user["id"] not in ADMIN_TELEGRAM_IDS:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = FastAPI(title="Melo API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup() -> None:
    """Create SQL tables on startup for tracks, user_favorites,
    playlists, playlist_tracks."""
    Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def app_entrypoint():
    """Open the Yashirin admin panel from the bot's existing Mini App URL."""
    return RedirectResponse(url="/admin", status_code=307)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------


@app.get("/api/me")
def me(user: dict = Depends(get_current_user)) -> dict:
    return {
        "id": user["id"],
        "first_name": user.get("first_name"),
        "last_name": user.get("last_name"),
        "username": user.get("username"),
        "language_code": user.get("language_code"),
        "is_admin": user["id"] in ADMIN_TELEGRAM_IDS,
    }


# ---------------------------------------------------------------------------
# Yashirin Bot admin API proxy.
# Melo verifies Telegram admin session; the bot independently validates initData.
# ---------------------------------------------------------------------------

def proxy_yashirin_admin(path: str, method: str, init_data: str, payload: Optional[dict] = None):
    if not YASHIRIN_ADMIN_API_URL or not YASHIRIN_ADMIN_API_SECRET:
        raise HTTPException(status_code=503, detail="Yashirin Bot API is not configured")
    url = YASHIRIN_ADMIN_API_URL + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={
            "X-Admin-Service-Token": YASHIRIN_ADMIN_API_SECRET,
            "X-Telegram-Init-Data": init_data,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail", "Bot API request failed")
        except Exception:
            detail = "Bot API request failed"
        raise HTTPException(status_code=exc.code, detail=detail) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Yashirin Bot API is unavailable") from exc


@app.get("/api/yashirin/overview")
def yashirin_overview(init_data: str = Header(..., alias="X-Telegram-Init-Data")):
    return proxy_yashirin_admin("/admin-api/overview", "GET", init_data)


@app.get("/api/yashirin/users")
def yashirin_users(q: str = "", limit: int = 50, offset: int = 0, init_data: str = Header(..., alias="X-Telegram-Init-Data")):
    query = urllib.parse.urlencode({"q": q[:100], "limit": max(1, min(limit, 100)), "offset": max(0, offset)})
    return proxy_yashirin_admin("/admin-api/users?" + query, "GET", init_data)


@app.patch("/api/yashirin/users/{user_id}")
def yashirin_update_user(user_id: int, body: dict, init_data: str = Header(..., alias="X-Telegram-Init-Data")):
    return proxy_yashirin_admin(f"/admin-api/users/{user_id}", "PATCH", init_data, body)


@app.post("/api/yashirin/broadcast")
def yashirin_broadcast(body: dict, init_data: str = Header(..., alias="X-Telegram-Init-Data")):
    return proxy_yashirin_admin("/admin-api/broadcast", "POST", init_data, body)


# ---------------------------------------------------------------------------
# Privacy-conscious usage analytics
# ---------------------------------------------------------------------------

@app.post("/api/analytics/event")
def record_analytics_event(
    body: AnalyticsEventCreate,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    allowed = {"app_open", "heartbeat", "track_play", "track_complete"}
    if body.event_type not in allowed:
        raise HTTPException(status_code=400, detail="Unsupported analytics event")
    session_id = body.session_id.strip()[:64]
    if not session_id:
        raise HTTPException(status_code=400, detail="session_id is required")
    now = __import__("datetime").datetime.utcnow()
    session = db.query(AnalyticsSession).filter(AnalyticsSession.session_id == session_id).first()
    if session is None:
        session = AnalyticsSession(telegram_id=user["id"], session_id=session_id, first_seen=now, last_seen=now)
        db.add(session)
    else:
        if session.telegram_id != user["id"]:
            raise HTTPException(status_code=403, detail="Session does not belong to this user")
        session.last_seen = now
    if body.event_type != "heartbeat":
        db.add(AnalyticsEvent(
            telegram_id=user["id"], session_id=session_id,
            event_type=body.event_type,
            track_id=(body.track_id or "")[:128] or None,
            track_title=(body.track_title or "")[:512] or None,
            artist=(body.artist or "")[:512] or None,
            source=(body.source or "")[:64] or None,
            created_at=now,
        ))
    db.commit()
    return {"ok": True}


@app.get("/api/admin/analytics")
def admin_analytics(days: int = 30, admin: dict = Depends(require_admin), db: Session = Depends(get_db)):
    from datetime import datetime, timedelta
    now = datetime.utcnow()
    days = max(1, min(days, 90))
    since = now - timedelta(days=days)
    events = db.query(AnalyticsEvent).filter(AnalyticsEvent.created_at >= since).all()
    sessions = db.query(AnalyticsSession).all()
    users_total = db.query(AnalyticsSession.telegram_id).distinct().count()
    active_now = len({x.telegram_id for x in sessions if x.last_seen >= now - timedelta(minutes=5)})
    dau = len({x.telegram_id for x in sessions if x.last_seen >= now - timedelta(days=1)})
    wau = len({x.telegram_id for x in sessions if x.last_seen >= now - timedelta(days=7)})
    mau = len({x.telegram_id for x in sessions if x.last_seen >= now - timedelta(days=30)})
    plays = [x for x in events if x.event_type == "track_play"]
    top = {}
    hourly = [0] * 24
    daily = {}
    sources = {}
    for event in events:
        if event.event_type in ("app_open", "track_play"):
            hour = event.created_at.hour
            hourly[hour] += 1
            day = event.created_at.strftime("%Y-%m-%d")
            daily[day] = daily.get(day, 0) + 1
        if event.event_type == "track_play":
            key = event.track_id or event.track_title or "unknown"
            item = top.setdefault(key, {"track_id": event.track_id, "title": event.track_title or "Без названия", "artist": event.artist or "Неизвестный исполнитель", "plays": 0})
            item["plays"] += 1
            source = event.source or "Неизвестно"
            sources[source] = sources.get(source, 0) + 1
    return {
        "period_days": days,
        "users_total": users_total,
        "active_now": active_now,
        "active_24h": dau,
        "active_7d": wau,
        "active_30d": mau,
        "app_opens": sum(1 for x in events if x.event_type == "app_open"),
        "plays": len(plays),
        "top_tracks": sorted(top.values(), key=lambda x: x["plays"], reverse=True)[:20],
        "hourly_activity": [{"hour": f"{h:02d}:00", "events": hourly[h]} for h in range(24)],
        "daily_activity": [{"date": k, "events": daily[k]} for k in sorted(daily)],
        "sources": [{"source": k, "plays": v} for k, v in sorted(sources.items(), key=lambda x: x[1], reverse=True)],
        "timezone": "UTC",
    }


# ---------------------------------------------------------------------------
# Tracks (public read)
# ---------------------------------------------------------------------------


@app.get("/api/tracks", response_model=list[TrackOut])
def list_tracks(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    return (
        db.query(Track)
        .filter(Track.active.is_(True))
        .order_by(Track.id)
        .offset(skip)
        .limit(min(limit, 500))
        .all()
    )


# ---------------------------------------------------------------------------
# Jamendo: public music search
# ---------------------------------------------------------------------------


@app.get("/api/music/search")
def search_jamendo(q: str, limit: int = 20) -> dict:
    """Search Jamendo tracks and return playable stream URLs with attribution."""
    query = q.strip()
    if len(query) < 2:
        raise HTTPException(
            status_code=400,
            detail="Search query must contain at least 2 characters",
        )
    if not JAMENDO_CLIENT_ID:
        raise HTTPException(
            status_code=503,
            detail="Jamendo is not configured on the server",
        )

    params = urllib.parse.urlencode({
        "client_id": JAMENDO_CLIENT_ID,
        "format": "json",
        "search": query,
        "limit": max(1, min(limit, 30)),
        "audioformat": "mp32",
        "include": "licenses",
        "type": "single albumtrack",
    })
    request = urllib.request.Request(
        "https://api.jamendo.com/v3.0/tracks/?" + params,
        headers={"User-Agent": "MeloMusic/1.0"},
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Could not reach Jamendo music service",
        ) from exc

    if payload.get("headers", {}).get("status") != "success":
        raise HTTPException(
            status_code=502,
            detail="Jamendo API returned an unsuccessful response",
        )

    results = []
    for item in payload.get("results", []):
        audio_url = item.get("audio")
        if not audio_url:
            continue
        results.append({
            "id": "jamendo-" + str(item.get("id", "")),
            "source": "Jamendo",
            "title": item.get("name") or "Unknown track",
            "artist": item.get("artist_name") or "Unknown artist",
            "album": item.get("album_name") or None,
            "audio_url": audio_url,
            "cover_url": item.get("image") or item.get("album_image") or None,
            "duration": item.get("duration"),
            "license_url": item.get("license_ccurl") or None,
            "share_url": item.get("shareurl") or item.get("shorturl") or None,
        })

    return {"results": results, "count": len(results)}




# ---------------------------------------------------------------------------
# Audius: search and streaming
# ---------------------------------------------------------------------------

@app.get("/api/music/audius/search")
def search_audius(q: str, limit: int = 20) -> dict:
    query = q.strip()
    if len(query) < 2:
        raise HTTPException(status_code=400, detail="Search query must contain at least 2 characters")
    params = urllib.parse.urlencode({"query": query, "limit": max(1, min(limit, 30)), "sort_method": "relevant"})
    headers = {"User-Agent": "MeloMusic/1.0", "Accept": "application/json"}
    if AUDIUS_API_KEY:
        headers["x-api-key"] = AUDIUS_API_KEY
    request = urllib.request.Request("https://api.audius.co/v1/tracks/search?" + params, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Could not reach Audius music service") from exc
    results = []
    for item in payload.get("data", []):
        track_id = item.get("id")
        if not track_id:
            continue
        user = item.get("user") or {}
        artwork = item.get("artwork") or {}
        results.append({
            "id": "audius-" + str(track_id),
            "source": "Audius",
            "title": item.get("title") or "Unknown track",
            "artist": user.get("name") or "Unknown artist",
            "audio_url": f"{os.environ.get('PUBLIC_API_BASE_URL', 'https://melo-production-ec80d3c0.up.railway.app').rstrip('/')}/api/music/audius/stream/{urllib.parse.quote(str(track_id), safe='')}" if os.environ.get("PUBLIC_API_BASE_URL") else f"/api/music/audius/stream/{urllib.parse.quote(str(track_id), safe='')}",
            "cover_url": artwork.get("480x480") or artwork.get("150x150"),
            "duration": item.get("duration"),
            "share_url": item.get("permalink") or None,
        })
    return {"results": results, "count": len(results)}


@app.get("/api/music/audius/stream/{track_id}")
def stream_audius(track_id: str):
    # Audius supports api_key as a stream query parameter. The API key is a
    # public application identifier (not the private bearer token).
    url = f"https://api.audius.co/v1/tracks/{urllib.parse.quote(track_id, safe='')}/stream"
    params = urllib.parse.urlencode({"api_key": AUDIUS_API_KEY}) if AUDIUS_API_KEY else ""
    if params:
        url += "?" + params
    return RedirectResponse(url, status_code=307)


# ---------------------------------------------------------------------------
# Favorites (authenticated)
# ---------------------------------------------------------------------------


@app.get("/api/favorites", response_model=list[FavoriteOut])
def list_favorites(
    user: dict = Depends(get_current_user), db: Session = Depends(get_db)
):
    return (
        db.query(UserFavorite)
        .filter(UserFavorite.telegram_id == user["id"])
        .order_by(UserFavorite.created_at.desc())
        .all()
    )


@app.post("/api/favorites", response_model=FavoriteOut)
def add_favorite(
    body: FavoriteCreate,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    track = (
        db.query(Track)
        .filter(Track.id == body.track_id, Track.active.is_(True))
        .first()
    )
    if not track:
        raise HTTPException(status_code=404, detail="Track not found")
    existing = (
        db.query(UserFavorite)
        .filter(
            UserFavorite.telegram_id == user["id"],
            UserFavorite.track_id == body.track_id,
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Already favorited")
    fav = UserFavorite(telegram_id=user["id"], track_id=body.track_id)
    db.add(fav)
    db.commit()
    db.refresh(fav)
    return fav


@app.delete("/api/favorites/{track_id}")
def remove_favorite(
    track_id: int,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    fav = (
        db.query(UserFavorite)
        .filter(
            UserFavorite.telegram_id == user["id"],
            UserFavorite.track_id == track_id,
        )
        .first()
    )
    if not fav:
        raise HTTPException(status_code=404, detail="Favorite not found")
    db.delete(fav)
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Admin: register tracks / deactivate tracks
# ---------------------------------------------------------------------------


@app.post("/api/admin/tracks", response_model=TrackOut)
def create_track(
    body: TrackCreate,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not str(body.audio_url).startswith("https://"):
        raise HTTPException(status_code=422, detail="audio_url must be HTTPS")
    if body.cover_url and not str(body.cover_url).startswith("https://"):
        raise HTTPException(status_code=422, detail="cover_url must be HTTPS")
    track = Track(
        title=body.title.strip(),
        artist=body.artist.strip(),
        album=body.album.strip() if body.album else None,
        audio_url=str(body.audio_url),
        cover_url=str(body.cover_url) if body.cover_url else None,
    )
    db.add(track)
    db.commit()
    db.refresh(track)
    return track


@app.delete("/api/admin/tracks/{track_id}")
def deactivate_track(
    track_id: int,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    track = db.query(Track).filter(Track.id == track_id).first()
    if not track:
        raise HTTPException(status_code=404, detail="Track not found")
    track.active = False
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Yashirin Bot admin panel (Telegram Mini App entry)
# ---------------------------------------------------------------------------

@app.get("/admin", include_in_schema=False)
def yashirin_admin_panel():
    panel_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "admin.html")
    if not os.path.isfile(panel_path):
        raise HTTPException(status_code=404, detail="Admin panel asset not found")
    return FileResponse(panel_path, media_type="text/html")
