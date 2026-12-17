"""Melo backend - .minimal production-conscious FastAPI API.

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
from urllib.parse import unquote

from fastapi import Depends, FastAPI, Header, HTTPException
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

    parsed: dict = {}
    for pair in init_data.split("&"):
        if "=" in pair:
            key, value = pair.split("=", 1)
            parsed[unquote(key)] = unquote(value)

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
# iTunes Search API proxy
# ---------------------------------------------------------------------------

@app.get("/api/music/itunes/search")
def search_itunes(q: str, limit: int = 20) -> dict:
    query = q.strip()

    if len(query) < 2:
        raise HTTPException(
            status_code=400,
            detail="Search query must contain at least 2 characters",
        )

    params = urllib.parse.urlencode({
        "term": query,
        "media": "music",
        "entity": "song",
        "limit": max(1, min(limit, 50)),
        "country": "us",
    })

    request = urllib.request.Request(
        "https://itunes.apple.com/search?" + params,
        headers={
            "User-Agent": "MeloMusic/1.0",
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Could not reach Apple iTunes Search API",
        ) from exc

    return {
        "resultCount": int(payload.get("resultCount", 0)),
        "results": payload.get("results", []),
    }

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
