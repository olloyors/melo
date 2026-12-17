import os
import hashlib
import hmac
import json
import time
from typing import Optional
from urllib.parse import unquote

from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import (
    create_engine, Column, Integer, String, Boolean, DateTime,
    ForeignKey, Text, func
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship
from pydantic import BaseModel, HttpUrl

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://localhost/melo")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
ADMIN_TELEGRAM_IDS = [
    int(x.strip())
    for x in os.environ.get("ADMIN_TELEGRAM_IDS", "7973160022").split(",")
    if x.strip()
]
AUTH_DATE_MAX_AGE = 24 * 60 * 60  # 24 hours in seconds

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class Track(Base):
    __tablename__ = "tracks"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(512), nullable=False)
    artist = Column(String(512), nullable=False)
    album = Column(String(512), nullable=True)
    audio_url = Column(String(2048), nullable=False)
    cover_url = Column(String(2048), nullable=True)
    active = Column(Boolean, default=True, nullable=False)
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
    position = Column(Integer, default=0)

    playlist = relationship("Playlist", back_populates="tracks")
    track = relationship("Track")


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------

class TrackCreate(BaseModel):
    title: str
    artist: str
    album: Optional[str] = None
    audio_url: HttpUrl
    cover_url: Optional[HttpUrl] = None


class TrackResponse(BaseModel):
    id: int
    title: str
    artist: str
    album: Optional[str] = None
    audio_url: str
    cover_url: Optional[str] = None
    active: bool

    class Config:
        from_attributes = True


class FavoriteCreate(BaseModel):
    track_id: int


class FavoriteResponse(BaseModel):
    id: int
    telegram_id: int
    track_id: int
    track: Optional[TrackResponse] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Telegram initData HMAC verification
# ---------------------------------------------------------------------------

def verify_telegram_init_data(init_data: str, bot_token: str) -> dict:
    """Verify Telegram Mini App initData and return parsed user data."""
    parsed = dict(
        pair.split("=", 1) for pair in init_data.split("&") if "=" in pair
    )
    parsed = {k: unquote(v) for k, v in parsed.items()}

    # Check auth_date freshness (24-hour window)
    auth_date = int(parsed.get("auth_date", 0))
    if time.time() - auth_date > AUTH_DATE_MAX_AGE:
        raise HTTPException(status_code=401, detail="initData expired")

    # Compute HMAC-SHA256 secret key
    secret_key = hmac.new(
        b"WebAppData", bot_token.encode(), hashlib.sha256
    ).digest()

    # Build data-check-string (sorted, excluding hash)
    data_check_string = "\n".join(
        f"{k}={v}" for k, v in sorted(parsed.items()) if k != "hash"
    )

    # Verify hash
    computed_hash = hmac.new(
        secret_key, data_check_string.encode(), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(computed_hash, parsed.get("hash", "")):
        raise HTTPException(status_code=401, detail="Invalid initData hash")

    user = json.loads(parsed.get("user", "{}"))
    if not user:
        raise HTTPException(status_code=401, detail="Missing user in initData")

    return user


# ---------------------------------------------------------------------------
# Dependency helpers
# ---------------------------------------------------------------------------

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(x_telegram_init_data: str = Header(...)) -> dict:
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(status_code=500, detail="Bot token not configured")
    user = verify_telegram_init_data(x_telegram_init_data, TELEGRAM_BOT_TOKEN)
    return user


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("id") not in ADMIN_TELEGRAM_IDS:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(title="Melo API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------

@app.get("/api/me")
def me(user: dict = Depends(get_current_user)):
    return {
        "id": user["id"],
        "first_name": user.get("first_name"),
        "last_name": user.get("last_name"),
        "username": user.get("username"),
        "is_admin": user["id"] in ADMIN_TELEGRAM_IDS,
    }


# ---------------------------------------------------------------------------
# Tracks (public)
# ---------------------------------------------------------------------------

@app.get("/api/tracks", response_model=list[TrackResponse])
def list_tracks(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    tracks = (
        db.query(Track)
        .filter(Track.active == True)
        .offset(skip)
        .limit(limit)
        .all()
    )
    return tracks


# ---------------------------------------------------------------------------
# Favorites (authenticated)
# ---------------------------------------------------------------------------

@app.get("/api/favorites", response_model=list[FavoriteResponse])
def list_favorites(user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    return (
        db.query(UserFavorite)
        .filter(UserFavorite.telegram_id == user["id"])
        .all()
    )


@app.post("/api/favorites", response_model=FavoriteResponse)
def add_favorite(body: FavoriteCreate, user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    existing = (
        db.query(UserFavorite)
        .filter(UserFavorite.telegram_id == user["id"], UserFavorite.track_id == body.track_id)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Already favorited")

    track = db.query(Track).filter(Track.id == body.track_id, Track.active == True).first()
    if not track:
        raise HTTPException(status_code=404, detail="Track not found")

    fav = UserFavorite(telegram_id=user["id"], track_id=body.track_id)
    db.add(fav)
    db.commit()
    db.refresh(fav)
    return fav


@app.delete("/api/favorites/{track_id}")
def remove_favorite(track_id: int, user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    fav = (
        db.query(UserFavorite)
        .filter(UserFavorite.telegram_id == user["id"], UserFavorite.track_id == track_id)
        .first()
    )
    if not fav:
        raise HTTPException(status_code=404, detail="Favorite not found")
    db.delete(fav)
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Admin: tracks management
# ---------------------------------------------------------------------------

@app.post("/api/admin/tracks", response_model=TrackResponse)
def create_track(body: TrackCreate, admin: dict = Depends(require_admin), db: Session = Depends(get_db)):
    track = Track(
        title=body.title,
        artist=body.artist,
        album=body.album,
        audio_url=str(body.audio_url),
        cover_url=str(body.cover_url) if body.cover_url else None,
    )
    db.add(track)
    db.commit()
    db.refresh(track)
    return track


@app.delete("/api/admin/tracks/{track_id}")
def deactivate_track(track_id: int, admin: dict = Depends(require_admin), db: Session = Depends(get_db)):
    track = db.query(Track).filter(Track.id == track_id).first()
    if not track:
        raise HTTPException(status_code=404, detail="Track not found")
    track.active = False
    db.commit()
    return {"ok": True}
