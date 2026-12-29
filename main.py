from datetime import datetime, timezone, timedelta
from typing import Optional
import os, hmac, hashlib, time, threading, sqlite3, json, base64
from urllib.parse import parse_qsl
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from sqlmodel import SQLModel, Field, Session, create_engine, select
from sqlalchemy import DateTime
import httpx, uvicorn

DB_URL = os.getenv("DATABASE_URL", "sqlite:///tea.db")
engine = create_engine(
    DB_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DB_URL else {},
)
os.makedirs("uploads", exist_ok=True)

DEFAULTS = {
    "vessel": ["Гайвань", "Чайник", "Типод"],
    "location": ["Дом", "Чайная", "Природа"],
    "mood": ["Радость", "Покой", "Грусть", "Вдохновение", "Уют"],
    "tea_type": ["Зелёный", "Белый", "Улун", "Шен пуэр", "Шу пуэр", "Красный", "Тёмный улун", "Травяной"],
}

MONTHS_GEN = ["", "января", "февраля", "марта", "апреля", "мая", "июня",
              "июля", "августа", "сентября", "октября", "ноября", "декабря"]

class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    telegram_id: int = Field(index=True, unique=True)
    username: Optional[str] = None
    first_name: Optional[str] = None
    photo_url: Optional[str] = None
    is_owner: bool = Field(default=False)

class Photo(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    mime: str = Field(default="image/jpeg")
    data_b64: str
    created_at: datetime = Field(default_factory=datetime.utcnow, sa_type=DateTime(timezone=False))

class TeaSession(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    tea_type: str
    tea_name: str
    vessel: str
    location: str
    mood: str = Field(default="")
    started_at: datetime = Field(sa_type=DateTime(timezone=False))
    ended_at: Optional[datetime] = Field(default=None, sa_type=DateTime(timezone=False))
    notes: Optional[str] = None
    photo_url: Optional[str] = None
    is_public: bool = True
    rating: Optional[int] = None
    brew_method: Optional[str] = None
    brew_temp: Optional[str] = None
    brew_details: Optional[str] = None

class CustomOption(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    category: str
    value: str

class SessionCreate(BaseModel):
    tea_type: str
    tea_name: str
    vessel: str
    location: str
    mood: Optional[str] = ""
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    notes: Optional[str] = None
    photo_url: Optional[str] = None
    is_public: bool = True
    rating: Optional[int] = None
    brew_method: Optional[str] = None
    brew_temp: Optional[str] = None
    brew_details: Optional[str] = None

class FinishSessionBody(BaseModel):
    rating: Optional[int] = None
    mood: Optional[str] = None
    brew_method: Optional[str] = None
    brew_temp: Optional[str] = None
    brew_details: Optional[str] = None
    notes: Optional[str] = None
    photo_url: Optional[str] = None
    ended_at: Optional[datetime] = None

def get_db():
    with Session(engine) as s:
        yield s

def to_naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt

def iso_utc(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat() + "Z"

def verify_init_data(init_data: str, token: str) -> dict:
    parsed = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        raise HTTPException(401, "no hash")
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret = hmac.new(b"WebAppData", token.encode(), hashlib.sha256).digest()
    computed = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(computed, received_hash):
        raise HTTPException(401, "bad signature")
    return parsed

def extract_tg_user(parsed: dict) -> dict:
    user_raw = parsed.get("user")
    if user_raw:
        try:
            u = json.loads(user_raw)
            if isinstance(u, dict) and u.get("id"):
                return {
                    "id": int(u["id"]),
                    "username": u.get("username"),
                    "first_name": u.get("first_name"),
                    "photo_url": u.get("photo_url"),
                }
        except Exception:
            pass
    if parsed.get("id"):
        return {
            "id": int(parsed["id"]),
            "username": parsed.get("username"),
            "first_name": parsed.get("first_name"),
            "photo_url": parsed.get("photo_url"),
        }
    raise HTTPException(401, "Не удалось определить пользователя Telegram")

def device_to_tg_id(device_id: str) -> int:
    h = hashlib.md5(device_id.encode("utf-8")).hexdigest()[:12]
    return -(int(h, 16) + 1)

def apply_owner_rules(db: Session, u: User, tg_id: int):
    owner_env = os.getenv("OWNER_ID", "").strip()
    changed = False
    if owner_env and str(tg_id) == owner_env:
        if not u.is_owner:
            u.is_owner = True
            changed = True
    elif not owner_env and tg_id > 0:
        any_owner = db.exec(select(User).where(User.is_owner == True)).first()
        if not any_owner and not u.is_owner:
            u.is_owner = True
            changed = True
    if changed:
        db.add(u)
        db.commit()
        db.refresh(u)

def current_user(
    x_init_data: Optional[str] = Header(None, alias="X-Init-Data"),
    x_device_id: Optional[str] = Header(None, alias="X-Device-Id"),
    db: Session = Depends(get_db),
) -> User:
    token = os.getenv("BOT_TOKEN", "").strip()

    if x_init_data:
        try:
            if token and token != "test":
                parsed = verify_init_data(x_init_data, token)
            else:
                parsed = dict(parse_qsl(x_init_data, keep_blank_values=True))
                parsed.pop("hash", None)
            info = extract_tg_user(parsed)
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(401, f"Ошибка initData: {e}")

        tg_id = info["id"]
        u = db.exec(select(User).where(User.telegram_id == tg_id)).first()
        if not u:
            u = User(
                telegram_id=tg_id,
                username=info.get("username"),
                first_name=info.get("first_name"),
                photo_url=info.get("photo_url"),
            )
            db.add(u); db.commit(); db.refresh(u)
        else:
            changed = False
            for k in ("username", "first_name", "photo_url"):
                if info.get(k) and getattr(u, k) != info.get(k):
                    setattr(u, k, info.get(k))
                    changed = True
            if changed:
                db.add(u); db.commit(); db.refresh(u)

        apply_owner_rules(db, u, tg_id)
        return u

    if x_device_id:
        tg_id = device_to_tg_id(x_device_id)
        u = db.exec(select(User).where(User.telegram_id == tg_id)).first()
        if not u:
            u = User(
                telegram_id=tg_id,
                username=f"guest_{x_device_id[:6]}",
                first_name="Гость",
            )
            db.add(u); db.commit(); db.refresh(u)
        return u

    raise HTTPException(401, "Открой через Telegram")

def get_tz_offset(x_tz_offset: Optional[str] = Header(None, alias="X-TZ-Offset")) -> int:
    try:
        return int(float(x_tz_offset or 0))
    except Exception:
        return 0

def local_shift(dt: datetime, tz_offset: int) -> datetime:
    return dt + timedelta(minutes=tz_offset)

def save_option(db: Session, user_id: int, category: str, value: str):
    v = (value or "").strip()
    if not v or v == "Другое":
        return
    if v in DEFAULTS.get(category, []):
        return
    existing = db.exec(select(CustomOption).where(
        CustomOption.user_id == user_id,
        CustomOption.category == category,
        CustomOption.value == v,
    )).first()
    if not existing:
        db.add(CustomOption(user_id=user_id, category=category, value=v))
        db.commit()

def delete_photo_by_url(db: Session, photo_url: Optional[str]):
    if not photo_url:
        return
    if photo_url.startswith("/api/photos/"):
        try:
            pid = int(photo_url.split("/api/photos/")[1].split("?")[0])
            p = db.get(Photo, pid)
            if p:
                db.delete(p)
        except Exception:
            pass
    elif photo_url.startswith("/uploads/"):
        p = os.path.join("uploads", os.path.basename(photo_url))
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass

def session_out(s: TeaSession, viewer: Optional[User] = None):
    dur = int((s.ended_at - s.started_at).total_seconds()) if s.ended_at else None
    is_mine = bool(viewer and s.user_id == viewer.id)
    is_owner = bool(viewer and viewer.is_owner)
    return {
        "id": s.id, "user_id": s.user_id, "tea_type": s.tea_type,
        "tea_name": s.tea_name, "vessel": s.vessel, "location": s.location,
        "mood": s.mood or "", "started_at": iso_utc(s.started_at),
        "ended_at": iso_utc(s.ended_at), "duration_seconds": dur,
        "notes": s.notes, "photo_url": s.photo_url, "is_public": s.is_public,
        "rating": s.rating, "brew_method": s.brew_method,
        "brew_temp": s.brew_temp, "brew_details": s.brew_details,
        "is_mine": is_mine,
        "can_delete": is_mine or is_owner,
        "can_finish": is_mine and not s.ended_at,
    }

def calc_stats(rows, tz_offset: int = 0):
    total = len(rows)
    if not total:
        return {
            "total": 0, "avg_duration_seconds": None, "avg_rating": None,
            "by_tea_type": {}, "by_tea_name": {}, "by_vessel": {},
            "by_location": {}, "by_mood": {}, "by_hour": {},
            "by_month": {}, "by_year": {}, "by_brew_method": {},
        }
    def cnt(k):
        c = {}
        for s in rows:
            v = getattr(s, k) or "—"
            c[v] = c.get(v, 0) + 1
        return dict(sorted(c.items(), key=lambda x: -x[1]))
    durs = [int((s.ended_at - s.started_at).total_seconds()) for s in rows if s.ended_at]
    ratings = [s.rating for s in rows if s.rating is not None]
    by_hour, by_month, by_year = {}, {}, {}
    for s in rows:
        loc = local_shift(s.started_at, tz_offset)
        h = f"{loc.hour:02d}:00"
        by_hour[h] = by_hour.get(h, 0) + 1
        m = loc.strftime("%Y-%m")
        by_month[m] = by_month.get(m, 0) + 1
        y = str(loc.year)
        by_year[y] = by_year.get(y, 0) + 1
    return {
        "total": total,
        "avg_duration_seconds": (sum(durs) / len(durs)) if durs else None,
        "avg_rating": (sum(ratings) / len(ratings)) if ratings else None,
        "by_tea_type": cnt("tea_type"), "by_tea_name": cnt("tea_name"),
        "by_vessel": cnt("vessel"), "by_location": cnt("location"),
        "by_mood": cnt("mood"), "by_hour": dict(sorted(by_hour.items())),
        "by_month": dict(sorted(by_month.items())),
        "by_year": dict(sorted(by_year.items())),
        "by_brew_method": cnt("brew_method"),
    }

def build_summary(rows, tz_offset: int = 0):
    total = len(rows)
    if not total:
        return None
    def cnt(k):
        c = {}
        for s in rows:
            v = getattr(s, k) or "—"
            c[v] = c.get(v, 0) + 1
        return dict(sorted(c.items(), key=lambda x: -x[1]))
    def most_least(obj):
        if not obj:
            return {"most": None, "least": None}
        items = list(obj.items())
        most = {"value": items[0][0], "count": items[0][1]}
        least = {"value": items[-1][0], "count": items[-1][1]} if len(items) > 1 else None
        return {"most": most, "least": least}
    durs = [int((s.ended_at - s.started_at).total_seconds()) for s in rows if s.ended_at]
    ratings = [s.rating for s in rows if s.rating is not None]
    photos = [s.photo_url for s in rows if s.photo_url]
    by_type = cnt("tea_type")
    by_name = cnt("tea_name")
    by_vessel = cnt("vessel")
    by_loc = cnt("location")
    by_mood = cnt("mood")
    by_brew = cnt("brew_method")
    by_hour = {}
    for s in rows:
        loc = local_shift(s.started_at, tz_offset)
        h = f"{loc.hour:02d}:00"
        by_hour[h] = by_hour.get(h, 0) + 1
    by_hour = dict(sorted(by_hour.items()))
    return {
        "total": total,
        "avg_duration_seconds": (sum(durs) / len(durs)) if durs else None,
        "avg_rating": (sum(ratings) / len(ratings)) if ratings else None,
        "criteria": [
            {"label": "Тип чая", "all": by_type, **most_least(by_type)},
            {"label": "Название", "all": by_name, **most_least(by_name)},
            {"label": "Посуда", "all": by_vessel, **most_least(by_vessel)},
            {"label": "Место", "all": by_loc, **most_least(by_loc)},
            {"label": "Настроение", "all": by_mood, **most_least(by_mood)},
            {"label": "Заваривание", "all": by_brew, **most_least(by_brew)},
            {"label": "Время суток", "all": by_hour, **most_least(by_hour)},
        ],
        "photos": photos[:24],
    }

def migrate_sqlite():
    if "sqlite" not in DB_URL:
        return
    try:
        path = engine.url.database
        if not path or not os.path.exists(path):
            return
        con = sqlite3.connect(path)
        cur = con.cursor()
        cur.execute('PRAGMA table_info("user")')
        ucols = {r[1] for r in cur.fetchall()}
        if ucols and "is_owner" not in ucols:
            cur.execute('ALTER TABLE "user" ADD COLUMN is_owner BOOLEAN DEFAULT 0')
        cur.execute("PRAGMA table_info(teasession)")
        cols = {r[1] for r in cur.fetchall()}
        if cols:
            for col, typ in [
                ("rating", "INTEGER"), ("brew_method", "TEXT"),
                ("brew_temp", "TEXT"), ("brew_details", "TEXT"),
            ]:
                if col not in cols:
                    cur.execute(f"ALTER TABLE teasession ADD COLUMN {col} {typ}")
        con.commit()
        con.close()
    except Exception as e:
        print("MIGRATION ERROR:", e)

app = FastAPI(title="Tea Diary API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def on_start():
    SQLModel.metadata.create_all(engine)
    migrate_sqlite()

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/api/me")
def me(u: User = Depends(current_user)):
    return {
        "id": u.id, "telegram_id": u.telegram_id,
        "username": u.username, "first_name": u.first_name,
        "is_owner": u.is_owner,
    }

@app.post("/api/upload")
async def upload_photo(file: UploadFile = File(...), db: Session = Depends(get_db)):
    raw = await file.read()
    if not raw:
        raise HTTPException(400, "Пустой файл")
    if len(raw) > 8 * 1024 * 1024:
        raise HTTPException(413, "Файл слишком большой (макс 8 МБ)")
    mime = (file.content_type or "image/jpeg").lower()
    if not mime.startswith("image/"):
        mime = "image/jpeg"
    b64 = base64.b64encode(raw).decode("ascii")
    p = Photo(mime=mime, data_b64=b64)
    db.add(p); db.commit(); db.refresh(p)
    return {"url": f"/api/photos/{p.id}"}

@app.get("/api/photos/{pid}")
def get_photo(pid: int, db: Session = Depends(get_db)):
    p = db.get(Photo, pid)
    if not p:
        raise HTTPException(404)
    try:
        data = base64.b64decode(p.data_b64)
    except Exception:
        raise HTTPException(500)
    return Response(content=data, media_type=p.mime, headers={"Cache-Control": "public, max-age=31536000"})

@app.get("/uploads/{name}")
def get_upload(name: str):
    p = os.path.join("uploads", name)
    if not os.path.exists(p):
        raise HTTPException(404)
    return FileResponse(p)

@app.post("/api/sessions")
def create_session(body: SessionCreate, u: User = Depends(current_user), db: Session = Depends(get_db)):
    try:
        started = to_naive_utc(body.started_at) or datetime.utcnow()
        ended = to_naive_utc(body.ended_at)
        s = TeaSession(
            user_id=u.id, tea_type=body.tea_type, tea_name=body.tea_name,
            vessel=body.vessel, location=body.location, mood=body.mood or "",
            started_at=started, ended_at=ended, notes=body.notes,
            photo_url=body.photo_url, is_public=body.is_public,
            rating=body.rating, brew_method=body.brew_method,
            brew_temp=body.brew_temp, brew_details=body.brew_details,
        )
        db.add(s); db.commit(); db.refresh(s)
        save_option(db, u.id, "tea_type", body.tea_type)
        save_option(db, u.id, "vessel", body.vessel)
        save_option(db, u.id, "location", body.location)
        if body.mood:
            save_option(db, u.id, "mood", body.mood)
        return session_out(s, u)
    except Exception as e:
        print("CREATE SESSION ERROR:", e)
        raise HTTPException(500, detail=f"Ошибка базы данных: {e}")

@app.post("/api/sessions/{sid}/finish")
def finish_session(
    sid: int,
    body: Optional[FinishSessionBody] = None,
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    s = db.get(TeaSession, sid)
    if not s or s.user_id != u.id:
        raise HTTPException(404)
    s.ended_at = to_naive_utc(body.ended_at) if (body and body.ended_at) else datetime.utcnow()
    if body:
        if body.rating is not None:
            s.rating = body.rating
        if body.mood is not None and body.mood.strip():
            s.mood = body.mood.strip()
            save_option(db, u.id, "mood", s.mood)
        if body.brew_method:
            s.brew_method = body.brew_method
        if body.brew_temp is not None:
            s.brew_temp = body.brew_temp
        if body.brew_details is not None:
            s.brew_details = body.brew_details
        if body.notes is not None:
            s.notes = body.notes
        if body.photo_url:
            if s.photo_url and s.photo_url != body.photo_url:
                delete_photo_by_url(db, s.photo_url)
            s.photo_url = body.photo_url
    db.add(s); db.commit(); db.refresh(s)
    return session_out(s, u)

@app.delete("/api/sessions/{sid}")
def delete_session(sid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(TeaSession, sid)
    if not s:
        raise HTTPException(404)
    if s.user_id != u.id and not u.is_owner:
        raise HTTPException(403, "Можно удалять только свои чаепития")
    delete_photo_by_url(db, s.photo_url)
    db.delete(s); db.commit()
    return {"ok": True}

@app.get("/api/sessions/mine")
def my_sessions(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(
        select(TeaSession).where(TeaSession.user_id == u.id)
        .order_by(TeaSession.started_at.desc())
    ).all()
    return [session_out(s, u) for s in rows]

@app.get("/api/stats/me")
def my_stats(
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
    tz_offset: int = Depends(get_tz_offset),
):
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id)).all()
    return calc_stats(rows, tz_offset)

@app.get("/api/options")
def my_options(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(select(CustomOption).where(CustomOption.user_id == u.id)).all()
    res = {"tea_type": [], "vessel": [], "location": [], "mood": []}
    for r in rows:
        if r.category in res:
            res[r.category].append(r.value)
    return res

@app.get("/api/users")
def list_users(q: Optional[str] = None, u: User = Depends(current_user), db: Session = Depends(get_db)):
    users = db.exec(select(User).where(User.id != u.id)).all()
    ql = (q or "").strip().lower()
    res = []
    for usr in users:
        if ql:
            hay = f"{usr.username or ''} {usr.first_name or ''}".lower()
            if ql not in hay:
                continue
        cnt = len(db.exec(
            select(TeaSession).where(
                TeaSession.user_id == usr.id,
                TeaSession.is_public == True,
            )
        ).all())
        res.append({
            "id": usr.id, "telegram_id": usr.telegram_id,
            "username": usr.username, "first_name": usr.first_name,
            "photo_url": usr.photo_url, "public_sessions": cnt,
            "is_owner": usr.is_owner,
        })
    return res

@app.delete("/api/users/{uid}")
def delete_user(uid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    if not u.is_owner:
        raise HTTPException(403, "Только владелец может удалять пользователей")
    if uid == u.id:
        raise HTTPException(400, "Нельзя удалить самого себя")
    usr = db.get(User, uid)
    if not usr:
        raise HTTPException(404)
    sessions = db.exec(select(TeaSession).where(TeaSession.user_id == uid)).all()
    for s in sessions:
        delete_photo_by_url(db, s.photo_url)
        db.delete(s)
    opts = db.exec(select(CustomOption).where(CustomOption.user_id == uid)).all()
    for o in opts:
        db.delete(o)
    db.delete(usr)
    db.commit()
    return {"ok": True}

@app.get("/api/users/{uid}")
def user_profile(
    uid: int,
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
    tz_offset: int = Depends(get_tz_offset),
):
    usr = db.get(User, uid)
    if not usr:
        raise HTTPException(404)
    rows = db.exec(
        select(TeaSession).where(
            TeaSession.user_id == uid,
            TeaSession.is_public == True,
        ).order_by(TeaSession.started_at.desc())
    ).all()
    return {
        "user": {
            "id": usr.id, "username": usr.username,
            "first_name": usr.first_name, "photo_url": usr.photo_url,
            "is_owner": usr.is_owner,
        },
        "sessions": [session_out(s, u) for s in rows],
        "stats": calc_stats(rows, tz_offset),
        "viewer_is_owner": u.is_owner,
    }

def _period_rows(db, user_id, year, month=None, tz_offset: int = 0):
    local_start = datetime(year, month or 1, 1)
    if month:
        local_end = datetime(year + 1, 1, 1) if month == 12 else datetime(year, month + 1, 1)
    else:
        local_end = datetime(year + 1, 1, 1)
    utc_start = local_start - timedelta(minutes=tz_offset)
    utc_end = local_end - timedelta(minutes=tz_offset)
    return db.exec(
        select(TeaSession).where(
            TeaSession.user_id == user_id,
            TeaSession.started_at >= utc_start,
            TeaSession.started_at < utc_end,
        ).order_by(TeaSession.started_at.desc())
    ).all()

@app.get("/api/summary/auto")
def summary_auto(
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
    tz_offset: int = Depends(get_tz_offset),
):
    now_utc = datetime.utcnow()
    now_local = local_shift(now_utc, tz_offset)
    tomorrow_local = now_local + timedelta(days=1)
    results = []
    if tomorrow_local.month != now_local.month:
        rows = _period_rows(db, u.id, now_local.year, now_local.month, tz_offset)
        data = build_summary(rows, tz_offset)
        if data:
            results.append({
                "type": "month", "year": now_local.year, "month": now_local.month,
                "title": f"Итоги {MONTHS_GEN[now_local.month]} {now_local.year}", "data": data,
            })
    if tomorrow_local.year != now_local.year:
        rows = _period_rows(db, u.id, now_local.year, None, tz_offset)
        data = build_summary(rows, tz_offset)
        if data:
            results.append({
                "type": "year", "year": now_local.year,
                "title": f"Итоги {now_local.year} года", "data": data,
            })
    return {"summaries": results}

@app.get("/api/summary/month/{year}/{month}")
def summary_month(
    year: int, month: int,
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
    tz_offset: int = Depends(get_tz_offset),
):
    rows = _period_rows(db, u.id, year, month, tz_offset)
    data = build_summary(rows, tz_offset)
    return {
        "type": "month", "year": year, "month": month,
        "title": f"Итоги {MONTHS_GEN[month]} {year}", "data": data,
    }

@app.get("/api/summary/year/{year}")
def summary_year(
    year: int,
    u: User = Depends(current_user),
    db: Session = Depends(get_db),
    tz_offset: int = Depends(get_tz_offset),
):
    rows = _period_rows(db, u.id, year, None, tz_offset)
    data = build_summary(rows, tz_offset)
    return {
        "type": "year", "year": year,
        "title": f"Итоги {year} года", "data": data,
    }

def _photo_ref_from_url(url):
    if not url: return None
    if url.startswith("/api/photos/"):
        try:
            pid = int(url.split("/api/photos/")[1].split("?")[0])
            return f"id:{pid}"
        except Exception:
            return None
    if url.startswith("/uploads/"):
        return f"upload:{os.path.basename(url)}"
    return None

@app.get("/api/backup/export")
def backup_export(u: User = Depends(current_user), db: Session = Depends(get_db)):
    if not u.is_owner:
        raise HTTPException(403, "Только владелец может делать резервную копию")
    all_users = db.exec(select(User)).all()
    all_sessions = db.exec(select(TeaSession)).all()
    all_options = db.exec(select(CustomOption)).all()
    all_photos = db.exec(select(Photo)).all()
    photos_out = {}
    for p in all_photos:
        photos_out[f"id:{p.id}"] = {"mime": p.mime, "data_b64": p.data_b64}
    for s in all_sessions:
        if s.photo_url and s.photo_url.startswith("/uploads/"):
            fname = os.path.basename(s.photo_url)
            key = f"upload:{fname}"
            if key not in photos_out:
                path = os.path.join("uploads", fname)
                if os.path.exists(path):
                    try:
                        with open(path, "rb") as f:
                            raw = f.read()
                        photos_out[key] = {"mime": "image/jpeg", "data_b64": base64.b64encode(raw).decode("ascii")}
                    except Exception:
                        pass
    users_out = [{
        "telegram_id": usr.telegram_id,
        "username": usr.username,
        "first_name": usr.first_name,
        "photo_url": usr.photo_url,
        "is_owner": usr.is_owner,
    } for usr in all_users]
    sessions_out = []
    for s in all_sessions:
        owner = db.get(User, s.user_id)
        if not owner: continue
        sessions_out.append({
            "telegram_id": owner.telegram_id,
            "tea_type": s.tea_type, "tea_name": s.tea_name,
            "vessel": s.vessel, "location": s.location,
            "mood": s.mood or "",
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "ended_at": s.ended_at.isoformat() if s.ended_at else None,
            "notes": s.notes, "is_public": s.is_public,
            "rating": s.rating, "brew_method": s.brew_method,
            "brew_temp": s.brew_temp, "brew_details": s.brew_details,
            "photo_ref": _photo_ref_from_url(s.photo_url),
        })
    options_out = []
    for o in all_options:
        owner = db.get(User, o.user_id)
        if not owner: continue
        options_out.append({"telegram_id": owner.telegram_id, "category": o.category, "value": o.value})
    return {
        "version": 1,
        "exported_at": datetime.utcnow().isoformat(),
        "users": users_out, "sessions": sessions_out,
        "options": options_out, "photos": photos_out,
    }

@app.post("/api/backup/import")
def backup_import(payload: dict, u: User = Depends(current_user), db: Session = Depends(get_db)):
    if not u.is_owner:
        raise HTTPException(403, "Только владелец может импортировать данные")
    photos_data = payload.get("photos", {}) or {}
    new_photo_urls = {}
    for ref, pdata in photos_data.items():
        try:
            p = Photo(mime=pdata.get("mime", "image/jpeg"), data_b64=pdata["data_b64"])
            db.add(p); db.commit(); db.refresh(p)
            new_photo_urls[ref] = f"/api/photos/{p.id}"
        except Exception as e:
            print("IMPORT PHOTO ERROR:", ref, e)
    user_map = {}
    for udata in payload.get("users", []) or []:
        tg_id = udata.get("telegram_id")
        if tg_id is None: continue
        usr = db.exec(select(User).where(User.telegram_id == tg_id)).first()
        if not usr:
            usr = User(
                telegram_id=tg_id,
                username=udata.get("username"),
                first_name=udata.get("first_name"),
                photo_url=udata.get("photo_url"),
                is_owner=udata.get("is_owner", False),
            )
            db.add(usr); db.commit(); db.refresh(usr)
        user_map[tg_id] = usr
    imported, skipped = 0, 0
    for sdata in payload.get("sessions", []) or []:
        tg_id = sdata.get("telegram_id")
        usr = user_map.get(tg_id)
        if not usr: skipped += 1; continue
        started_str = sdata.get("started_at")
        if not started_str: skipped += 1; continue
        try:
            started_dt = datetime.fromisoformat(started_str)
        except Exception:
            skipped += 1; continue
        existing = db.exec(select(TeaSession).where(
            TeaSession.user_id == usr.id,
            TeaSession.tea_name == sdata.get("tea_name", ""),
            TeaSession.started_at == started_dt,
        )).first()
        if existing: skipped += 1; continue
        ended_dt = None
        if sdata.get("ended_at"):
            try: ended_dt = datetime.fromisoformat(sdata["ended_at"])
            except Exception: pass
        new_photo_url = new_photo_urls.get(sdata.get("photo_ref")) if sdata.get("photo_ref") else None
        s = TeaSession(
            user_id=usr.id,
            tea_type=sdata.get("tea_type", "Другое"),
            tea_name=sdata.get("tea_name", ""),
            vessel=sdata.get("vessel", ""),
            location=sdata.get("location", ""),
            mood=sdata.get("mood") or "",
            started_at=started_dt, ended_at=ended_dt,
            notes=sdata.get("notes"), photo_url=new_photo_url,
            is_public=sdata.get("is_public", True),
            rating=sdata.get("rating"), brew_method=sdata.get("brew_method"),
            brew_temp=sdata.get("brew_temp"), brew_details=sdata.get("brew_details"),
        )
        db.add(s); imported += 1
    db.commit()
    for odata in payload.get("options", []) or []:
        tg_id = odata.get("telegram_id")
        usr = user_map.get(tg_id)
        if not usr: continue
        existing = db.exec(select(CustomOption).where(
            CustomOption.user_id == usr.id,
            CustomOption.category == odata.get("category", ""),
            CustomOption.value == odata.get("value", ""),
        )).first()
        if not existing:
            db.add(CustomOption(user_id=usr.id, category=odata.get("category", ""), value=odata.get("value", "")))
    db.commit()
    return {
        "ok": True,
        "sessions_imported": imported,
        "sessions_skipped": skipped,
        "users": len(user_map),
        "photos": len(new_photo_urls),
    }

@app.get("/", response_class=HTMLResponse)
def index():
    return MINI_APP_HTML

def setup_bot_menu():
    token = os.getenv("BOT_TOKEN")
    webapp_url = (os.getenv("WEBAPP_URL") or "https://tea-diary.onrender.com").strip()
    if not token or token == "test":
        return
    try:
        httpx.post(
            f"https://api.telegram.org/bot{token}/setChatMenuButton",
            json={"menu_button": {"type": "web_app", "text": "🍵 Чайный дневник", "web_app": {"url": webapp_url}}},
            timeout=10,
        )
        httpx.post(
            f"https://api.telegram.org/bot{token}/setMyCommands",
            json={"commands": [{"command": "start", "description": "Открыть чайный дневник"}]},
            timeout=10,
        )
    except Exception as e:
        print("BOT MENU SETUP ERROR:", e)

def bot_worker():
    token = os.getenv("BOT_TOKEN")
    webapp_url = (os.getenv("WEBAPP_URL") or "https://tea-diary.onrender.com").strip()
    if not token or token == "test":
        return
    setup_bot_menu()
    offset = 0
    while True:
        try:
            r = httpx.get(
                f"https://api.telegram.org/bot{token}/getUpdates",
                params={"offset": offset, "timeout": 25}, timeout=35,
            )
            for upd in r.json().get("result", []):
                offset = upd["update_id"] + 1
                msg = upd.get("message")
                if not msg or not msg.get("text"):
                    continue
                if msg["text"].startswith("/start"):
                    chat_id = msg["chat"]["id"]
                    markup = {"inline_keyboard": [[{
                        "text": "🍵 Открыть чайный дневник",
                        "web_app": {"url": webapp_url},
                    }]]} if webapp_url else None
                    httpx.post(
                        f"https://api.telegram.org/bot{token}/sendMessage",
                        json={
                            "chat_id": chat_id,
                            "text": "Нажми кнопку ниже, чтобы открыть чайный дневник 🍵",
                            "reply_markup": markup,
                        },
                    )
        except Exception:
            time.sleep(3)

threading.Thread(target=bot_worker, daemon=True).start()

MINI_APP_HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>茶 Чайный дневник</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&family=Cormorant+Garamond:wght@500;600;700&family=Noto+Serif+SC:wght@500;700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #070b09;
    --bg2: #0e1612;
    --card: rgba(16, 26, 21, 0.93);
    --card2: rgba(23, 36, 29, 0.96);
    --ink: #f4ead5;
    --ink2: #d8c9ad;
    --muted: #9aab9e;
    --red: #e63b2e;
    --red2: #ff5a3c;
    --gold: #e8b84b;
    --gold2: #ffd978;
    --jade: #38b88a;
    --line: rgba(232, 184, 75, 0.28);
  }
  * { box-sizing: border-box; font-family: "Cormorant Garamond", Georgia, serif; -webkit-tap-highlight-color: transparent; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    padding-bottom: 96px;
    min-height: 100vh;
    background-image:
      radial-gradient(circle at 15% 8%, rgba(230, 59, 46, 0.22), transparent 38%),
      radial-gradient(circle at 85% 18%, rgba(232, 184, 75, 0.14), transparent 42%),
      radial-gradient(circle at 50% 90%, rgba(56, 184, 138, 0.12), transparent 50%),
      url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='460' height='360' viewBox='0 0 460 360'%3E%3Cg fill='none' stroke='%23e8b84b' stroke-opacity='0.12' stroke-width='1.4'%3E%3Cpath d='M0 280 Q80 190 160 245 T320 230 T460 260'/%3E%3Cpath d='M0 320 Q100 240 200 290 T400 280 T460 310'/%3E%3Ccircle cx='90' cy='85' r='32' stroke='%23e63b2e' stroke-opacity='0.22'/%3E%3Ccircle cx='370' cy='70' r='22' stroke='%23ffd978' stroke-opacity='0.18'/%3E%3Cpath d='M40 130 q40 -24 80 0 M300 115 q36 -20 72 0'/%3E%3C/g%3E%3C/svg%3E");
    background-attachment: fixed;
  }
  .wrap { max-width: 520px; margin: 0 auto; padding: 0 14px; }

  .topbar { display: flex; align-items: center; gap: 12px; padding: 18px 4px 12px; }
  .seal {
    width: 48px; height: 48px; border-radius: 12px;
    background: linear-gradient(145deg, #ff4b38, #b32016);
    display: flex; align-items: center; justify-content: center;
    font-family: "Noto Serif SC", serif; font-size: 26px; color: #fff3dc;
    box-shadow: 0 4px 18px rgba(230,59,46,.45), inset 0 0 0 2px rgba(255,217,120,.35);
    border: 1px solid rgba(255,217,120,.45);
  }
  .title-block h1 { margin: 0; font-family: "Playfair Display", serif; font-size: 25px; color: var(--gold2); letter-spacing: .5px; font-weight: 700; text-shadow: 0 2px 12px rgba(0,0,0,.5); }
  .title-block .sub { font-size: 11px; color: var(--muted); letter-spacing: 2px; text-transform: uppercase; margin-top: 2px; }

  .page { display: none; animation: fade .22s ease; }
  .page.active { display: block; }
  @keyframes fade { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: none; } }

  .card {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 18px;
    padding: 16px;
    margin-bottom: 14px;
    box-shadow: 0 8px 28px rgba(0,0,0,.45), inset 0 1px 0 rgba(255,217,120,.08);
    position: relative;
    backdrop-filter: blur(8px);
  }
  .card::before {
    content: ""; position: absolute; inset: 5px; border-radius: 14px;
    border: 1px solid rgba(232,184,75,.09); pointer-events: none;
  }

  .hero-btn {
    width: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center;
    padding: 28px 18px; border-radius: 20px; border: 1px solid rgba(255,217,120,.45);
    background: linear-gradient(135deg, #ff4b38 0%, #c6281c 60%, #8f180f 100%);
    color: #fff6e3; font-size: 24px; font-weight: 700; letter-spacing: .5px; line-height: 1.25;
    box-shadow: 0 12px 28px rgba(230,59,46,.38), inset 0 1px 0 rgba(255,255,255,.22);
    margin-bottom: 14px; cursor: pointer; gap: 6px; text-align: center;
    font-family: "Playfair Display", "Cormorant Garamond", Georgia, serif;
    transition: transform .12s;
  }
  .hero-btn:active { transform: scale(.98); }
  .hero-btn.secondary {
    background: linear-gradient(135deg, #1d3a2e 0%, #10241c 100%);
    color: var(--gold2); border: 1.5px solid rgba(232,184,75,.45);
    box-shadow: 0 8px 22px rgba(0,0,0,.4), inset 0 1px 0 rgba(255,217,120,.12);
  }
  .hero-btn small { display: block; font-size: 13px; font-weight: 500; opacity: .88; letter-spacing: .2px; font-family: "Cormorant Garamond", serif; }
  .hero-btn.secondary small { color: var(--ink2); opacity: .85; }

  .section-title { font-family: "Playfair Display", serif; font-size: 18px; color: var(--gold2); margin: 4px 2px 10px; font-weight: 700; letter-spacing: .3px; }
  label { display: block; font-size: 13px; color: var(--muted); margin: 12px 0 6px; letter-spacing: .5px; }
  input, select, textarea {
    width: 100%; padding: 12px 13px; border-radius: 12px;
    border: 1px solid rgba(232,184,75,.35);
    background: rgba(8, 14, 11, 0.88); color: var(--ink); font-size: 16px; outline: none;
    font-family: "Cormorant Garamond", Georgia, serif;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--gold2); box-shadow: 0 0 0 2px rgba(232,184,75,.15); }
  input::placeholder, textarea::placeholder { color: #75857a; font-style: italic; }

  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 6px; }
  .chip {
    padding: 10px 14px; border-radius: 12px;
    background: rgba(15, 25, 20, 0.9); color: var(--ink);
    border: 1px solid rgba(232,184,75,.28);
    font-size: 15px; cursor: pointer; transition: .15s; font-weight: 500;
  }
  .chip.sel {
    background: linear-gradient(135deg, #ff5a3c, #c6281c);
    color: #fff6e3; font-weight: 700; border-color: var(--gold2);
    box-shadow: 0 4px 14px rgba(230,59,46,.35);
  }
  .chip.saved {
    border-color: rgba(56,184,138,.45);
    background: rgba(22, 48, 38, 0.9);
  }
  .chip.saved.sel {
    background: linear-gradient(135deg, #2ea87b, #1c6e50);
    border-color: var(--gold2);
  }

  .btn {
    width: 100%; padding: 15px; border-radius: 14px; border: 1px solid rgba(255,217,120,.35);
    background: linear-gradient(135deg, #ff5a3c, #c6281c);
    color: #fff6e3; font-weight: 700; font-size: 18px; margin-top: 12px; cursor: pointer;
    box-shadow: 0 8px 20px rgba(230,59,46,.28);
    font-family: "Cormorant Garamond", Georgia, serif;
  }
  .btn.sec {
    background: rgba(20, 35, 28, 0.92); color: var(--gold2); border: 1.5px solid rgba(232,184,75,.35);
    box-shadow: none;
  }
  .btn.danger {
    background: rgba(80, 20, 15, 0.92); color: #ff9c8f; border: 1.5px solid rgba(255,90,60,.5);
    box-shadow: none;
  }
  .btn.small { width: auto; padding: 9px 16px; font-size: 15px; margin-top: 8px; }
  .btn:disabled { opacity: .45; }

  .wizard-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .step-info { font-size: 13px; color: var(--gold2); letter-spacing: 1px; font-family: "Playfair Display", serif; }
  .progress { height: 5px; background: rgba(232,184,75,.15); border-radius: 4px; margin-top: 8px; overflow: hidden; }
  .progress > div { height: 100%; background: linear-gradient(90deg, var(--red2), var(--gold2)); transition: width .25s; }

  .tabs {
    position: fixed; bottom: 0; left: 0; right: 0; z-index: 500;
    display: flex; justify-content: center; gap: 6px;
    background: rgba(7, 11, 9, 0.96); backdrop-filter: blur(12px);
    border-top: 1px solid rgba(232,184,75,.22);
    padding: 8px 10px calc(8px + env(safe-area-inset-bottom));
  }
  .tab {
    flex: 1; max-width: 110px; text-align: center; padding: 8px 4px;
    font-size: 12px; color: var(--muted); background: transparent;
    border: 1px solid transparent; border-radius: 12px; cursor: pointer;
    font-weight: 500;
  }
  .tab.active {
    color: var(--gold2); background: rgba(230,59,46,.18);
    border-color: rgba(255,217,120,.35); font-weight: 700;
  }

  .item {
    background: var(--card2);
    border: 1px solid rgba(232,184,75,.22);
    border-radius: 15px; padding: 13px; margin-bottom: 11px;
    box-shadow: 0 4px 14px rgba(0,0,0,.35);
    cursor: pointer;
  }
  .item.active-session { border-color: var(--gold2); box-shadow: 0 0 0 1px rgba(232,184,75,.35), 0 8px 22px rgba(230,59,46,.2); }
  .item img { width: 100%; border-radius: 11px; margin-top: 9px; max-height: 230px; object-fit: cover; border: 1px solid rgba(232,184,75,.3); cursor: zoom-in; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .muted { color: var(--muted); font-size: 13px; }
  .tea-name { font-family: "Playfair Display", serif; font-size: 18px; font-weight: 700; color: var(--gold2); }
  .badge {
    font-size: 12px; padding: 3px 9px; border-radius: 20px;
    background: rgba(230,59,46,.18); color: #ffb4a8; border: 1px solid rgba(255,90,60,.35);
    font-weight: 600;
  }
  .stat-row { display: flex; justify-content: space-between; padding: 7px 0; font-size: 15px; }
  .bar-wrap { height: 6px; background: rgba(232,184,75,.15); border-radius: 4px; overflow: hidden; margin-bottom: 7px; }
  .bar { height: 100%; background: linear-gradient(90deg, var(--red2), var(--gold2)); border-radius: 4px; }
  .divider { height: 1px; background: rgba(232,184,75,.2); margin: 12px 0; }
  .empty { text-align: center; color: var(--muted); padding: 26px 10px; font-size: 15px; font-style: italic; }
  .search-box { position: relative; margin-bottom: 12px; }
  .search-box input { padding-left: 38px; }
  .search-box::before { content: "🔍"; position: absolute; left: 12px; top: 12px; font-size: 15px; opacity: .65; }
  .timer { font-family: "Playfair Display", serif; font-size: 23px; color: var(--gold2); font-weight: 700; letter-spacing: .5px; }
  .photo-prev { width: 100%; border-radius: 11px; margin-top: 10px; border: 1px solid rgba(232,184,75,.35); max-height: 220px; object-fit: cover; }
  .uploading-text { color: var(--gold2); font-size: 14px; margin-top: 8px; font-style: italic; }

  .stars { display: flex; gap: 10px; justify-content: center; padding: 8px 0 4px; }
  .star {
    font-size: 42px; line-height: 1; cursor: pointer; color: #4d4536;
    transition: transform .12s, color .12s; background: none; border: none; padding: 0;
  }
  .star.on { color: var(--gold2); text-shadow: 0 2px 14px rgba(232,184,75,.55); transform: scale(1.08); }
  .star:active { transform: scale(.92); }

  .del-btn {
    background: rgba(80, 20, 15, 0.8); color: #ff9c8f;
    border: 1px solid rgba(255,90,60,.45);
    border-radius: 10px; padding: 6px 10px; font-size: 14px; cursor: pointer;
  }

  .modal {
    position: fixed; inset: 0; z-index: 1000;
    background: rgba(4, 7, 6, 0.94); backdrop-filter: blur(8px);
    overflow-y: auto; padding: 20px 0 40px;
    display: none;
  }
  .modal.show { display: block; }

  .fullscreen-page {
    position: fixed; inset: 0; z-index: 900;
    background: var(--bg);
    background-image:
      radial-gradient(circle at 15% 8%, rgba(230, 59, 46, 0.22), transparent 38%),
      radial-gradient(circle at 85% 18%, rgba(232, 184, 75, 0.14), transparent 42%),
      radial-gradient(circle at 50% 90%, rgba(56, 184, 138, 0.12), transparent 50%);
    overflow-y: auto; padding: 16px 0 100px;
    display: none;
  }
  .fullscreen-page.show { display: block; }

  .summary-hero {
    background: linear-gradient(135deg, #ff4b38, #8f180f);
    color: #fff6e3; padding: 26px 20px; text-align: center;
    border-radius: 20px; margin-bottom: 14px;
    border: 1px solid rgba(255,217,120,.45);
    box-shadow: 0 12px 30px rgba(0,0,0,.5);
  }
  .summary-hero .seal2 {
    width: 54px; height: 54px; margin: 0 auto 10px;
    border-radius: 13px; background: rgba(255,255,255,.15);
    display: flex; align-items: center; justify-content: center;
    font-family: "Noto Serif SC", serif; font-size: 31px;
    border: 1px solid rgba(255,217,120,.45);
  }
  .summary-hero h2 { margin: 4px 0 6px; font-family: "Playfair Display", serif; font-size: 26px; letter-spacing: .5px; }
  .summary-hero .totals { font-size: 15px; opacity: .94; }
  .summary-hero .totals b { font-size: 22px; color: var(--gold2); }

  .crit-row { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid rgba(232,184,75,.15); }
  .crit-row:last-child { border-bottom: none; }
  .crit-row .lbl { flex: 0 0 96px; color: var(--muted); font-size: 13px; }
  .crit-row .val { flex: 1; font-weight: 600; color: var(--ink); font-size: 15px; }
  .crit-row .val small { font-weight: 400; color: var(--muted); display: block; font-size: 12px; }
  .crit-row .num { font-family: "Playfair Display", serif; color: var(--gold2); font-weight: 700; }

  .photo-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
  .photo-grid img { width: 100%; aspect-ratio: 1; object-fit: cover; border-radius: 8px; border: 1px solid rgba(232,184,75,.3); cursor: zoom-in; }

  .img-modal {
    position: fixed; inset: 0; z-index: 2000;
    background: rgba(0,0,0,0.95);
    display: none; align-items: center; justify-content: center;
    padding: 16px;
  }
  .img-modal.show { display: flex; }
  .img-modal img { max-width: 100%; max-height: 90vh; border-radius: 12px; border: 1px solid rgba(232,184,75,.35); object-fit: contain; }
  .img-close {
    position: absolute; top: 16px; right: 16px;
    background: rgba(20,35,28,0.9); border: 1px solid rgba(232,184,75,.4);
    color: var(--gold2); border-radius: 12px; padding: 8px 12px;
    font-size: 18px; cursor: pointer;
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="seal">茶</div>
    <div class="title-block">
      <h1>Чайный дневник</h1>
      <div class="sub">Чай · Ритуал · Гармония</div>
    </div>
  </div>

  <div id="page-home" class="page active">
    <div id="home_active"></div>
    <div class="card" style="padding: 22px 16px; text-align:center">
      <div class="section-title" style="text-align:center">Новое чаепитие</div>
      <button class="hero-btn" onclick="startWizard('now')">
        🍵 Начать чаепитие
        <small>Запустить таймер прямо сейчас</small>
      </button>
      <button class="hero-btn secondary" onclick="startWizard('done')">
        📜 Добавить чаепитие
        <small>Если уже попил — указать время и фото</small>
      </button>
    </div>
    <div id="home_overview"></div>
  </div>

  <div id="page-mine" class="page">
    <div class="section-title">Мои чаепития</div>
    <div id="mine_list"></div>
  </div>

  <div id="page-stats" class="page">
    <div class="section-title">Статистика</div>
    <div class="card">
      <div class="section-title" style="margin-top:0">Итоги периодов</div>
      <button class="btn sec" onclick="openMonthSummary()">📅 Итоги текущего месяца</button>
      <button class="btn sec" onclick="openYearSummary()">🏮 Итоги текущего года</button>
      <div id="backup_button_wrap" style="display:none; margin-top:10px; text-align:center">
        <button class="btn sec small" onclick="openBackupModal()">💾 Резервная копия</button>
      </div>
    </div>
    <div id="stats_box"></div>
  </div>

  <div id="page-users" class="page">
    <div class="section-title">Люди</div>
    <div class="search-box">
      <input id="user_search" placeholder="Поиск по нику / имени..." oninput="loadUsers()">
    </div>
    <div id="users_list"></div>
  </div>

  <div id="page-wizard" class="page">
    <div class="card">
      <div class="wizard-top">
        <div class="step-info" id="wiz_step_info">Шаг 1 из 5</div>
        <button class="btn sec small" onclick="cancelWizard()">✕ Закрыть</button>
      </div>
      <div class="progress"><div id="wiz_progress" style="width:20%"></div></div>
      <div id="wiz_body" style="margin-top:6px"></div>
      <div style="display:flex; gap:10px; margin-top:14px">
        <button id="wiz_back" class="btn sec" onclick="prevStep()">← Назад</button>
        <button id="wiz_next" class="btn" onclick="nextStep()">Далее →</button>
      </div>
    </div>
  </div>
</div>

<div id="profile_modal" class="fullscreen-page">
  <div class="wrap">
    <div class="card">
      <div class="row">
        <div class="section-title" style="margin:0" id="prof_title"></div>
        <button class="btn sec small" style="margin:0" onclick="closeProfile()">← Назад</button>
      </div>
      <div id="profile_body" style="margin-top:10px"></div>
    </div>
  </div>
</div>

<div id="detail_modal" class="modal" style="z-index:1100">
  <div class="wrap" id="detail_content"></div>
</div>

<div id="finish_modal" class="modal" style="z-index:1200">
  <div class="wrap">
    <div class="card">
      <div class="row">
        <div class="section-title" style="margin:0">Завершить чаепитие</div>
        <button class="btn sec small" style="margin:0" onclick="closeFinishModal()">✕</button>
      </div>
      <div class="muted" id="finish_sub" style="margin-top:4px"></div>

      <label>Оценка чая</label>
      <div class="stars" id="finish_stars"></div>

      <label>Настроение</label>
      <div class="chips" id="finish_mood_chips"></div>
      <div id="finish_custom_mood_box" style="display:none">
        <label>Своё настроение</label>
        <input id="finish_custom_mood" placeholder="Например, Ностальгия" oninput="finishState.custom_mood=this.value">
      </div>

      <label>Способ заваривания</label>
      <div class="chips" id="finish_brew_chips"></div>

      <div id="finish_brew_temp_box" style="display:none">
        <label>Температура воды</label>
        <input id="finish_brew_temp" placeholder="Например, 90°C или 95°C">
      </div>

      <div id="finish_brew_details_box" style="display:none">
        <label id="finish_brew_details_label">Детали заваривания</label>
        <textarea id="finish_brew_details" rows="2" placeholder="Количество проливов / время настаивания..."></textarea>
      </div>

      <label>Мысли после чаепития</label>
      <textarea id="finish_notes" rows="3" placeholder="Короткая заметка: вкус, послевкусие, мысли..."></textarea>

      <label>Фото чаепития</label>
      <input type="file" accept="image/*" onchange="uploadFinishPhoto(this)">
      <div id="finish_photo_prev"></div>

      <button class="btn" id="finish_submit_btn" onclick="submitFinish()">Завершить и сохранить</button>
    </div>
  </div>
</div>

<div id="summary_modal" class="modal" style="z-index:1300">
  <div class="wrap" id="summary_content"></div>
</div>

<div id="backup_modal" class="modal" style="z-index:1400">
  <div class="wrap">
    <div class="card">
      <div class="row">
        <div class="section-title" style="margin:0">Резервная копия</div>
        <button class="btn sec small" style="margin:0" onclick="closeBackupModal()">✕</button>
      </div>
      <div class="muted" style="margin-top:6px">Скачай все записи в JSON перед переездом на новую базу.</div>
      <button class="btn sec" onclick="exportBackup()">⬇️ Скачать резервную копию</button>
      <label>Импортировать из JSON</label>
      <input type="file" accept=".json,application/json" onchange="importBackup(this)">
      <div id="backup_status" class="muted" style="margin-top:8px"></div>
    </div>
  </div>
</div>

<div id="img_modal" class="img-modal" onclick="closeImage()">
  <button class="img-close" onclick="event.stopPropagation(); closeImage()">✕</button>
  <img id="img_modal_src" src="" onclick="event.stopPropagation()">
</div>

<div class="tabs">
  <button class="tab active" data-tab="home" onclick="go('home')">🏮 Главная</button>
  <button class="tab" data-tab="mine" onclick="go('mine')">📋 Мои</button>
  <button class="tab" data-tab="stats" onclick="go('stats')">📊 Статы</button>
  <button class="tab" data-tab="users" onclick="go('users')">👥 Люди</button>
</div>

<script>
const tg = window.Telegram?.WebApp;
if (tg) { tg.ready(); tg.expand(); }

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function getInitData() {
  if (tg && tg.initData) return tg.initData;
  try {
    const hash = window.location.hash || '';
    const m = hash.match(/tgWebAppData=([^&]+)/);
    if (m) return decodeURIComponent(m[1]);
    const search = window.location.search || '';
    const m2 = search.match(/tgWebAppData=([^&]+)/);
    if (m2) return decodeURIComponent(m2[1]);
  } catch (e) {}
  return '';
}

function getDeviceId() {
  let id = localStorage.getItem('tea_device_id');
  if (!id) {
    id = 'dev_' + Math.random().toString(36).slice(2) + Date.now().toString(36);
    localStorage.setItem('tea_device_id', id);
  }
  return id;
}

const headers = () => {
  const h = {"Content-Type": "application/json"};
  const initData = getInitData();
  if (initData) h["X-Init-Data"] = initData;
  h["X-Device-Id"] = getDeviceId();
  h["X-TZ-Offset"] = String(-new Date().getTimezoneOffset());
  return h;
};

let CURRENT_USER = { id: null, is_owner: false };
let SESSIONS_CACHE = {};
let profileUid = null;

function cacheSessions(rows) {
  if (Array.isArray(rows)) rows.forEach(s => { SESSIONS_CACHE[s.id] = s; });
}

async function loadMe() {
  try {
    const r = await fetch('/api/me', {headers: headers()});
    if (r.ok) CURRENT_USER = await r.json();
  } catch (e) {}
  const bw = document.getElementById('backup_button_wrap');
  if (bw) bw.style.display = CURRENT_USER.is_owner ? 'block' : 'none';
}

let OPTIONS = {tea_type:[], vessel:[], location:[], mood:[]};
const BASE = {
  tea_type: ["Зелёный","Белый","Улун","Шен пуэр","Шу пуэр","Красный","Тёмный улун","Травяной"],
  vessel: ["Гайвань","Чайник","Типод"],
  location: ["Дом","Чайная","Природа"],
  mood: ["Радость","Покой","Грусть","Вдохновение","Уют"],
};
function listFor(cat) {
  const result = [...BASE[cat]];
  const seen = new Set(BASE[cat]);
  (OPTIONS[cat] || []).forEach(v => {
    if (!seen.has(v) && v !== 'Другое') { result.push(v); seen.add(v); }
  });
  result.push('Другое');
  return result;
}
function basePlusSaved(cat) {
  const result = [...BASE[cat]];
  const seen = new Set(BASE[cat]);
  (OPTIONS[cat] || []).forEach(v => {
    if (!seen.has(v) && v !== 'Другое') { result.push(v); seen.add(v); }
  });
  return result;
}

async function fetchOptions() {
  try {
    const r = await fetch('/api/options', {headers: headers()});
    if (r.ok) OPTIONS = await r.json();
  } catch (e) {}
}

function compressImage(file, maxSize = 1000, quality = 0.78) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      let w = img.width, h = img.height;
      if (!w || !h) return reject(new Error('Пустое изображение'));
      if (Math.max(w, h) > maxSize) {
        const k = maxSize / Math.max(w, h);
        w = Math.round(w * k);
        h = Math.round(h * k);
      }
      const canvas = document.createElement('canvas');
      canvas.width = w; canvas.height = h;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, w, h);
      canvas.toBlob(blob => {
        if (!blob) return reject(new Error('Не удалось сжать фото'));
        resolve(blob);
      }, 'image/jpeg', quality);
    };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('Не удалось прочитать фото')); };
    img.src = url;
  });
}

async function uploadCompressed(file) {
  const blob = await compressImage(file);
  const fd = new FormData();
  fd.append('file', blob, 'photo.jpg');
  const r = await fetch('/api/upload', { method: 'POST', body: fd });
  if (!r.ok) {
    const txt = await r.text();
    throw new Error('Сервер вернул ' + r.status + ': ' + txt);
  }
  const j = await r.json();
  if (!j.url) throw new Error('Сервер не вернул URL фото');
  return j.url;
}

let wiz = null;
let activeTimer = null;

function nowLocalInput(offsetMin = 0) {
  const d = new Date(Date.now() + offsetMin * 60000);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function wizTotalSteps() {
  return wiz && wiz.mode === 'done' ? 6 : 5;
}

function startWizard(mode) {
  wiz = {
    mode, step: 0,
    tea_type: "", custom_tea_type: "",
    tea_name: "",
    vessel_type: "", vessel_note: "", vessel_saved: "",
    location: "", custom_location: "",
    mood: "", custom_mood: "",
    notes: "", photo_url: null, uploading: false, uploadPromise: null,
    rating: null, brew_method: "", brew_temp: "", brew_details: "",
    started_at: mode === 'done' ? nowLocalInput(-30) : nowLocalInput(0),
    ended_at: nowLocalInput(0),
  };
  renderWizard();
  go('wizard');
}

function cancelWizard() { wiz = null; go('home'); }

function renderStars(current, idPrefix = 'wiz_star') {
  let html = '<div class="stars">';
  for (let i = 1; i <= 5; i++) {
    html += `<button type="button" class="star ${i <= (current || 0) ? 'on' : ''}" onclick="pickStar('${idPrefix}', ${i})">★</button>`;
  }
  html += '</div>';
  return html;
}

function pickStar(prefix, val) {
  if (prefix === 'wiz_star' && wiz) {
    wiz.rating = val;
    renderWizard();
  } else if (prefix === 'finish_star') {
    finishState.rating = val;
    renderFinishStars();
  }
}

function renderMoodChips(containerId, currentMood, customMood, onPick) {
  const box = document.getElementById(containerId);
  const savedMoods = basePlusSaved('mood');
  const isCustomActive = currentMood === 'Другое';
  box.innerHTML = savedMoods.map(m =>
    `<button type="button" class="chip ${currentMood===m?'sel':''}" onclick="${onPick}('${esc(m).replace(/'/g,"\\'")}')">${esc(m)}</button>`
  ).join('') + `<button type="button" class="chip ${isCustomActive?'sel':''}" onclick="${onPick}('Другое')">Другое</button>`;
  const customBox = document.getElementById(containerId.replace('_chips', '_custom_box'));
  if (customBox) {
    customBox.style.display = isCustomActive ? 'block' : 'none';
  }
}

function renderWizard() {
  if (!wiz) return;
  const total = wizTotalSteps();
  document.getElementById('wiz_step_info').textContent = `Шаг ${wiz.step + 1} из ${total}`;
  document.getElementById('wiz_progress').style.width = `${((wiz.step + 1) / total) * 100}%`;
  const body = document.getElementById('wiz_body');
  const back = document.getElementById('wiz_back');
  const next = document.getElementById('wiz_next');
  back.style.visibility = wiz.step === 0 ? 'hidden' : 'visible';
  const isLast = wiz.step === total - 1;
  next.textContent = isLast
    ? (wiz.mode === 'now' ? '🍵 Начать чаепитие' : '✓ Сохранить чаепитие')
    : 'Далее →';

  if (wiz.step === 0) {
    body.innerHTML = `
      <label>Выбери тип чая</label>
      <div class="chips">${listFor('tea_type').map(t => `<button class="chip ${wiz.tea_type===t?'sel':''}" onclick="pickTea('${esc(t).replace(/'/g,"\\'")}')">${esc(t)}</button>`).join('')}</div>
      ${wiz.tea_type==='Другое' ? `<label>Напиши свой тип</label><input id="w_custom_tea" value="${esc(wiz.custom_tea_type)}" placeholder="Например, Габа" oninput="wiz.custom_tea_type=this.value">` : ''}
    `;
  } else if (wiz.step === 1) {
    body.innerHTML = `
      <label>Название чая</label>
      <input id="w_name" value="${esc(wiz.tea_name)}" placeholder="Например, Да Хун Пао" oninput="wiz.tea_name=this.value">
    `;
    setTimeout(() => document.getElementById('w_name')?.focus(), 100);
  } else if (wiz.step === 2) {
    const savedVessels = (OPTIONS.vessel || []).filter(v => v && !BASE.vessel.includes(v));
    const selectedSaved = wiz.vessel_saved && savedVessels.includes(wiz.vessel_saved);
    body.innerHTML = `
      <label>Посуда для заваривания</label>
      <div class="chips">
        ${BASE.vessel.map(v => `<button class="chip ${wiz.vessel_type===v && !selectedSaved ? 'sel' : ''}" onclick="pickVesselType('${v}')">${v}</button>`).join('')}
      </div>
      ${wiz.vessel_type ? `
        <label>Уточнить (необязательно)</label>
        <input value="${esc(wiz.vessel_note)}" placeholder="Например, Исинский 130 мл" oninput="wiz.vessel_note=this.value">
      ` : ''}
      ${savedVessels.length ? `
        <label>Ваши сохранённые варианты</label>
        <div class="chips">
          ${savedVessels.map(v => `<button class="chip saved ${selectedSaved && wiz.vessel_saved===v ? 'sel' : ''}" onclick="pickSavedVessel('${esc(v).replace(/'/g,"\\'")}')">${esc(v)}</button>`).join('')}
        </div>
      ` : ''}
    `;
  } else if (wiz.step === 3) {
    body.innerHTML = `
      <label>Где пьёшь?</label>
      <div class="chips">${listFor('location').map(l => `<button class="chip ${wiz.location===l?'sel':''}" onclick="pickLoc('${esc(l).replace(/'/g,"\\'")}')">${esc(l)}</button>`).join('')}</div>
      ${wiz.location==='Другое' ? `<label>Напиши место</label><input value="${esc(wiz.custom_location)}" placeholder="Например, На балконе" oninput="wiz.custom_location=this.value">` : ''}
    `;
  } else if (wiz.step === 4) {
    if (wiz.mode === 'now') {
      body.innerHTML = `
        <label>Время начала</label>
        <input type="datetime-local" id="w_start" value="${wiz.started_at}" oninput="wiz.started_at=this.value" onchange="wiz.started_at=this.value">
        <div class="muted" style="margin-top:8px">Таймер запустится с этого времени. Настроение, оценку, способ заваривания, мысли и фото добавишь в самом конце — при завершении чаепития.</div>
      `;
    } else {
      body.innerHTML = `
        <label>Когда начал</label>
        <input type="datetime-local" id="w_start" value="${wiz.started_at}" oninput="wiz.started_at=this.value" onchange="wiz.started_at=this.value">
        <label>Когда закончил</label>
        <input type="datetime-local" id="w_end" value="${wiz.ended_at}" oninput="wiz.ended_at=this.value" onchange="wiz.ended_at=this.value">
      `;
    }
  } else if (wiz.step === 5) {
    body.innerHTML = `
      <label>Оценка чая</label>
      ${renderStars(wiz.rating, 'wiz_star')}

      <label>Настроение</label>
      <div class="chips" id="wiz_mood_chips"></div>
      <div id="wiz_mood_custom_box" style="display:none">
        <label>Своё настроение</label>
        <input id="wiz_custom_mood" value="${esc(wiz.custom_mood)}" placeholder="Например, Ностальгия" oninput="wiz.custom_mood=this.value">
      </div>

      <label>Способ заваривания</label>
      <div class="chips">
        ${["Проливы","Настаивание","Варка"].map(m => `<button type="button" class="chip ${wiz.brew_method===m?'sel':''}" onclick="pickWizBrew('${m}')">${m}</button>`).join('')}
      </div>
      ${(wiz.brew_method==='Проливы' || wiz.brew_method==='Настаивание') ? `
        <label>Температура воды</label>
        <input value="${esc(wiz.brew_temp)}" placeholder="Например, 90°C" oninput="wiz.brew_temp=this.value">
        <label>Детали (${wiz.brew_method === 'Проливы' ? 'проливы' : 'время настаивания'})</label>
        <textarea rows="2" placeholder="${wiz.brew_method === 'Проливы' ? 'Сколько проливов, время...' : 'Сколько минут настаивал...'}" oninput="wiz.brew_details=this.value">${esc(wiz.brew_details)}</textarea>
      ` : ''}
      ${wiz.brew_method==='Варка' ? `
        <label>Способ варки</label>
        <textarea rows="2" placeholder="Опиши способ варки..." oninput="wiz.brew_details=this.value">${esc(wiz.brew_details)}</textarea>
      ` : ''}

      <label>Мысли после чаепития</label>
      <textarea rows="3" placeholder="Короткая заметка: вкус, послевкусие, мысли..." oninput="wiz.notes=this.value">${esc(wiz.notes)}</textarea>

      <label>Фото</label>
      <input type="file" accept="image/*" onchange="uploadWizardPhoto(this)">
      <div id="w_photo_prev">${wiz.photo_url ? `<img class="photo-prev" src="${wiz.photo_url}" onerror="this.style.display='none'" onclick="openImage('${wiz.photo_url}')">` : ''}</div>
    `;
    renderWizMood();
  }
}

function renderWizMood() {
  if (!wiz || wiz.step !== 5) return;
  renderMoodChips('wiz_mood_chips', wiz.mood, wiz.custom_mood, 'pickWizMood');
  const inp = document.getElementById('wiz_custom_mood');
  if (inp) inp.value = wiz.custom_mood || '';
}

function pickWizMood(v) {
  wiz.mood = v;
  if (v !== 'Другое') wiz.custom_mood = '';
  renderWizard();
}
function pickTea(v){ wiz.tea_type = v; renderWizard(); }
function pickVesselType(v){ wiz.vessel_type = v; wiz.vessel_saved = ""; renderWizard(); }
function pickSavedVessel(v){ wiz.vessel_saved = v; wiz.vessel_type = ""; wiz.vessel_note = ""; renderWizard(); }
function pickLoc(v){ wiz.location = v; renderWizard(); }
function pickWizBrew(v){ wiz.brew_method = v; renderWizard(); }

function prevStep(){ if (wiz && wiz.step > 0) { wiz.step--; renderWizard(); } }

async function uploadWizardPhoto(inp){
  const f = inp.files[0]; if (!f || !wiz) return;
  wiz.uploading = true;
  wiz.photo_url = null;
  const box = document.getElementById('w_photo_prev');
  if (box) box.innerHTML = '<div class="uploading-text">Сжимаю и загружаю фото…</div>';
  wiz.uploadPromise = uploadCompressed(f)
    .then(url => {
      if (!wiz) return;
      wiz.photo_url = url;
      const b = document.getElementById('w_photo_prev');
      if (b) b.innerHTML = `<img class="photo-prev" src="${url}" onerror="this.style.display='none'" onclick="openImage('${url}')">`;
    })
    .catch(e => {
      alert('Ошибка загрузки фото: ' + e.message);
      const b = document.getElementById('w_photo_prev');
      if (b) b.innerHTML = '';
    })
    .finally(() => {
      if (wiz) wiz.uploading = false;
    });
  await wiz.uploadPromise;
}

async function nextStep(){
  if (!wiz) return;
  if (wiz.step === 0) {
    if (!wiz.tea_type) return alert('Выбери тип чая');
    if (wiz.tea_type === 'Другое' && !wiz.custom_tea_type.trim()) return alert('Впиши свой тип чая');
  }
  if (wiz.step === 1 && !wiz.tea_name.trim()) return alert('Напиши название чая');
  if (wiz.step === 2) {
    const hasVessel = wiz.vessel_saved || wiz.vessel_type;
    if (!hasVessel) return alert('Выбери посуду');
  }
  if (wiz.step === 3) {
    if (!wiz.location) return alert('Выбери место');
    if (wiz.location === 'Другое' && !wiz.custom_location.trim()) return alert('Впиши своё место');
  }
  if (wiz.step === 4) {
    const sInput = document.getElementById('w_start');
    const eInput = document.getElementById('w_end');
    if (sInput) wiz.started_at = sInput.value || wiz.started_at;
    if (eInput) wiz.ended_at = eInput.value || wiz.ended_at;
  }

  const total = wizTotalSteps();
  if (wiz.step < total - 1) {
    wiz.step++;
    renderWizard();
    return;
  }

  if (wiz.uploading && wiz.uploadPromise) {
    const btn = document.getElementById('wiz_next');
    if (btn) btn.disabled = true;
    await wiz.uploadPromise;
    if (btn) btn.disabled = false;
  }

  const finalTea = wiz.tea_type === 'Другое' ? wiz.custom_tea_type.trim() : wiz.tea_type;
  let finalVessel = '';
  if (wiz.vessel_saved) {
    finalVessel = wiz.vessel_saved;
  } else {
    const note = (wiz.vessel_note || '').trim();
    finalVessel = note ? `${wiz.vessel_type} · ${note}` : wiz.vessel_type;
  }
  const finalLoc = wiz.location === 'Другое' ? wiz.custom_location.trim() : wiz.location;

  const payload = {
    tea_type: finalTea,
    tea_name: wiz.tea_name.trim(),
    vessel: finalVessel,
    location: finalLoc,
    mood: "",
    is_public: true,
  };

  if (wiz.started_at) {
    const d = new Date(wiz.started_at);
    if (!isNaN(d.getTime())) payload.started_at = d.toISOString();
  }

  if (wiz.mode === 'done') {
    if (!wiz.ended_at) return alert('Укажи время окончания');
    const endDate = new Date(wiz.ended_at);
    const startDate = payload.started_at ? new Date(payload.started_at) : new Date();
    if (isNaN(endDate.getTime()) || isNaN(startDate.getTime())) return alert('Некорректное время');
    if (endDate <= startDate) return alert('Конец должен быть позже начала');

    if (wiz.mood === 'Другое' && !wiz.custom_mood.trim()) return alert('Впиши своё настроение');
    const finalMood = wiz.mood === 'Другое' ? wiz.custom_mood.trim() : wiz.mood;

    payload.ended_at = endDate.toISOString();
    payload.photo_url = wiz.photo_url;
    payload.rating = wiz.rating;
    payload.brew_method = wiz.brew_method || null;
    payload.brew_temp = wiz.brew_temp || null;
    payload.brew_details = wiz.brew_details || null;
    payload.notes = wiz.notes.trim() || null;
    payload.mood = finalMood || "";
  }

  try {
    const r = await fetch('/api/sessions', {
      method: 'POST', headers: headers(), body: JSON.stringify(payload)
    });
    if (!r.ok) {
      const txt = await r.text();
      return alert('Ошибка сохранения (' + r.status + '): ' + txt);
    }
  } catch (e) {
    return alert('Сеть / сервер не ответил: ' + e.message);
  }

  if (tg) tg.HapticFeedback?.notificationOccurred('success');
  wiz = null;
  await fetchOptions();
  go(payload.ended_at ? 'mine' : 'home');
  loadAll();
}

async function finishSession(id){
  const session = SESSIONS_CACHE[id];
  if (session && session.can_finish) {
    openFinishModal(session);
    return;
  }
  const r = await fetch('/api/sessions/mine', { headers: headers() });
  if (!r.ok) return alert('Ошибка загрузки');
  const rows = await r.json();
  cacheSessions(rows);
  const found = (Array.isArray(rows) ? rows : []).find(x => x.id === id);
  if (!found) return;
  openFinishModal(found);
}

let finishState = {
  session: null, rating: null, mood: "", custom_mood: "",
  brew_method: "", brew_temp: "", brew_details: "",
  photo_url: null, notes: "", uploading: false, uploadPromise: null,
};

function openFinishModal(session) {
  finishState = {
    session, rating: session.rating || null,
    mood: session.mood || "",
    custom_mood: "",
    brew_method: session.brew_method || "",
    brew_temp: session.brew_temp || "",
    brew_details: session.brew_details || "",
    photo_url: null,
    notes: session.notes || "",
    uploading: false, uploadPromise: null,
  };
  document.getElementById('finish_sub').textContent = `${session.tea_name} · ${session.tea_type}`;
  document.getElementById('finish_brew_temp').value = finishState.brew_temp || '';
  document.getElementById('finish_brew_details').value = finishState.brew_details || '';
  document.getElementById('finish_notes').value = finishState.notes || '';
  document.getElementById('finish_photo_prev').innerHTML = '';
  const fileInp = document.querySelector('#finish_modal input[type="file"]');
  if (fileInp) fileInp.value = '';
  renderFinishStars();
  renderFinishMood();
  renderFinishBrew();
  document.getElementById('finish_modal').classList.add('show');
}

function closeFinishModal() {
  document.getElementById('finish_modal').classList.remove('show');
}

function renderFinishStars() {
  const box = document.getElementById('finish_stars');
  box.innerHTML = '';
  for (let i = 1; i <= 5; i++) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'star ' + (i <= (finishState.rating || 0) ? 'on' : '');
    b.textContent = '★';
    b.onclick = () => { finishState.rating = i; renderFinishStars(); };
    box.appendChild(b);
  }
}

function renderFinishMood() {
  const box = document.getElementById('finish_mood_chips');
  const savedMoods = basePlusSaved('mood');
  const isCustom = finishState.mood === 'Другое';
  box.innerHTML = savedMoods.map(m =>
    `<button type="button" class="chip ${finishState.mood===m?'sel':''}" onclick="pickFinishMood('${esc(m).replace(/'/g,"\\'")}')">${esc(m)}</button>`
  ).join('') + `<button type="button" class="chip ${isCustom?'sel':''}" onclick="pickFinishMood('Другое')">Другое</button>`;
  const customBox = document.getElementById('finish_custom_mood_box');
  customBox.style.display = isCustom ? 'block' : 'none';
  const inp = document.getElementById('finish_custom_mood');
  if (inp) inp.value = finishState.custom_mood || '';
}

function pickFinishMood(m) {
  finishState.mood = m;
  if (m !== 'Другое') finishState.custom_mood = '';
  renderFinishMood();
}

function renderFinishBrew() {
  const methods = ["Проливы", "Настаивание", "Варка"];
  const box = document.getElementById('finish_brew_chips');
  box.innerHTML = methods.map(m =>
    `<button type="button" class="chip ${finishState.brew_method===m?'sel':''}" onclick="pickFinishBrew('${m}')">${m}</button>`
  ).join('');
  const tempBox = document.getElementById('finish_brew_temp_box');
  const detBox = document.getElementById('finish_brew_details_box');
  const detLabel = document.getElementById('finish_brew_details_label');
  const detArea = document.getElementById('finish_brew_details');
  if (finishState.brew_method === 'Проливы' || finishState.brew_method === 'Настаивание') {
    tempBox.style.display = 'block';
    detBox.style.display = 'block';
    detLabel.textContent = finishState.brew_method === 'Проливы' ? 'Проливы и время' : 'Время настаивания';
    detArea.placeholder = finishState.brew_method === 'Проливы' ? 'Сколько проливов, по сколько секунд...' : 'Сколько минут настаивал...';
  } else if (finishState.brew_method === 'Варка') {
    tempBox.style.display = 'none';
    detBox.style.display = 'block';
    detLabel.textContent = 'Опиши способ варки';
    detArea.placeholder = 'Например, на медленном огне 10 минут...';
  } else {
    tempBox.style.display = 'none';
    detBox.style.display = 'none';
  }
}

function pickFinishBrew(m) {
  finishState.brew_method = m;
  renderFinishBrew();
}

async function uploadFinishPhoto(inp) {
  const f = inp.files[0]; if (!f) return;
  finishState.uploading = true;
  finishState.photo_url = null;
  const box = document.getElementById('finish_photo_prev');
  if (box) box.innerHTML = '<div class="uploading-text">Сжимаю и загружаю фото…</div>';
  finishState.uploadPromise = uploadCompressed(f)
    .then(url => {
      finishState.photo_url = url;
      const b = document.getElementById('finish_photo_prev');
      if (b) b.innerHTML = `<img class="photo-prev" src="${url}" onerror="this.style.display='none'" onclick="openImage('${url}')">`;
    })
    .catch(e => {
      alert('Ошибка загрузки фото: ' + e.message);
      const b = document.getElementById('finish_photo_prev');
      if (b) b.innerHTML = '';
    })
    .finally(() => {
      finishState.uploading = false;
    });
  await finishState.uploadPromise;
}

async function submitFinish() {
  if (!finishState.session) return;

  if (finishState.uploading && finishState.uploadPromise) {
    const btn = document.getElementById('finish_submit_btn');
    if (btn) { btn.disabled = true; btn.textContent = 'Ждём загрузку фото…'; }
    await finishState.uploadPromise;
    if (btn) { btn.disabled = false; btn.textContent = 'Завершить и сохранить'; }
  }

  let finalMood = finishState.mood;
  if (finalMood === 'Другое') {
    const cm = (document.getElementById('finish_custom_mood')?.value || '').trim();
    if (!cm) return alert('Впиши своё настроение');
    finalMood = cm;
  }
  const body = {
    rating: finishState.rating,
    mood: finalMood || null,
    brew_method: finishState.brew_method || null,
    brew_temp: document.getElementById('finish_brew_temp').value.trim() || null,
    brew_details: document.getElementById('finish_brew_details').value.trim() || null,
    notes: document.getElementById('finish_notes').value.trim() || null,
    photo_url: finishState.photo_url,
  };
  const r = await fetch(`/api/sessions/${finishState.session.id}/finish`, {
    method: 'POST', headers: headers(), body: JSON.stringify(body)
  });
  if (!r.ok) {
    const txt = await r.text();
    return alert('Ошибка завершения (' + r.status + '): ' + txt);
  }
  if (tg) tg.HapticFeedback?.notificationOccurred('success');
  closeFinishModal();
  await fetchOptions();
  loadAll();
}

function fmtDur(sec){
  if (sec == null) return 'идёт...';
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m} мин`;
  return `${Math.floor(m / 60)} ч ${m % 60} мин`;
}

function fmtTime(iso){
  if (!iso) return '';
  return new Date(iso).toLocaleString('ru-RU', { day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit' });
}

function liveElapsed(startIso){
  const start = new Date(startIso).getTime();
  return Math.max(0, Math.floor((Date.now() - start) / 1000));
}

function starsInline(rating){
  if (!rating) return '';
  return ' ' + '★'.repeat(rating) + '☆'.repeat(5 - rating);
}

function renderActiveCard(s){
  const canFinish = s.can_finish !== false;
  return `
    <div class="card item active-session" style="margin-bottom:14px" onclick="openSessionDetail(${s.id})">
      <div class="row">
        <div>
          <div class="tea-name">⏳ ${esc(s.tea_name)}</div>
          <div class="muted">${esc(s.tea_type)} · ${esc(s.vessel)} · ${esc(s.location)}</div>
        </div>
        <div class="timer" id="timer_${s.id}">${fmtDur(liveElapsed(s.started_at))}</div>
      </div>
      ${canFinish ? `<button class="btn" onclick="event.stopPropagation(); finishSession(${s.id})">Завершить чаепитие</button>` : ''}
    </div>`;
}

function sessionCard(s){
  const done = !!s.ended_at;
  const extra = [];
  if (s.brew_method) extra.push(s.brew_method + (s.brew_temp ? ` · ${s.brew_temp}` : ''));
  if (s.brew_details) extra.push(s.brew_details);
  const photoUrl = s.photo_url || '';
  return `
    <div class="item" onclick="openSessionDetail(${s.id})">
      <div class="row">
        <div class="tea-name">${esc(s.tea_name)}${starsInline(s.rating)}</div>
        <div style="display:flex; align-items:center; gap:6px">
          <span class="badge">${done ? fmtDur(s.duration_seconds) : '⏳ идёт'}</span>
          ${s.can_delete ? `<button class="del-btn" onclick="event.stopPropagation(); deleteSession(${s.id})" title="Удалить">🗑</button>` : ''}
        </div>
      </div>
      <div class="muted" style="margin-top:4px">${esc(s.tea_type)} · ${esc(s.vessel)} · ${esc(s.location)}${s.mood ? ' · ' + esc(s.mood) : ''}</div>
      ${extra.length ? `<div class="muted" style="margin-top:2px">☕ ${esc(extra.join(' — '))}</div>` : ''}
      <div class="muted" style="margin-top:2px">${fmtTime(s.started_at)}${s.ended_at ? ' — ' + fmtTime(s.ended_at) : ''}</div>
      ${s.notes ? `<div style="margin-top:8px;font-size:15px;line-height:1.4">${esc(s.notes)}</div>` : ''}
      ${photoUrl ? `<img src="${esc(photoUrl)}" onerror="this.style.display='none'" onclick="event.stopPropagation(); openImage('${esc(photoUrl)}')">` : ''}
    </div>`;
}

async function loadAll(){
  let rows = [];
  try {
    const r = await fetch('/api/sessions/mine', { headers: headers() });
    if (r.ok) rows = await r.json();
  } catch (e) {}
  if (!Array.isArray(rows)) rows = [];
  cacheSessions(rows);
  const active = rows.filter(x => !x.ended_at);

  document.getElementById('home_active').innerHTML = active.map(renderActiveCard).join('');
  const last = rows[0];
  document.getElementById('home_overview').innerHTML = `
    <div class="card">
      <div class="section-title">Кратко</div>
      <div class="stat-row"><span>Всего записей</span><b>${rows.length}</b></div>
      ${last ? `<div class="divider"></div><div class="muted">Последний чай</div><div class="tea-name" style="margin-top:4px">${esc(last.tea_name)}${starsInline(last.rating)}</div><div class="muted">${esc(last.tea_type)} · ${fmtTime(last.started_at)}</div>` : '<div class="empty">Пока пусто — начни первое чаепитие 🍵</div>'}
    </div>`;

  document.getElementById('mine_list').innerHTML = rows.length
    ? rows.map(s => s.ended_at ? sessionCard(s) : renderActiveCard(s)).join('')
    : '<div class="empty">Записей пока нет</div>';

  if (activeTimer) clearInterval(activeTimer);
  if (active.length) {
    activeTimer = setInterval(() => {
      active.forEach(s => {
        const el = document.getElementById('timer_' + s.id);
        if (el) el.textContent = fmtDur(liveElapsed(s.started_at));
      });
    }, 1000);
  }
}

async function loadStats(){
  let s = null;
  try {
    const r = await fetch('/api/stats/me', { headers: headers() });
    if (r.ok) s = await r.json();
  } catch (e) {}
  if (!s || !s.total) {
    document.getElementById('stats_box').innerHTML = '<div class="card empty">Нет данных. Добавь первое чаепитие 🍵</div>';
    return;
  }
  const block = (title, obj) => {
    const entries = Object.entries(obj || {});
    if (!entries.length) return '';
    const max = Math.max(...entries.map(e => e[1]), 1);
    return `<div class="card"><div class="section-title">${title}</div>` +
      entries.slice(0, 7).map(([k, v]) =>
        `<div class="stat-row"><span>${esc(k)}</span><b>${v}</b></div>
         <div class="bar-wrap"><div class="bar" style="width:${Math.round(v / max * 100)}%"></div></div>`
      ).join('') + `</div>`;
  };
  document.getElementById('stats_box').innerHTML = `
    <div class="card">
      <div class="stat-row"><span>Всего чаепитий</span><b>${s.total}</b></div>
      <div class="divider"></div>
      <div class="stat-row"><span>Средняя длительность</span><b>${fmtDur(s.avg_duration_seconds)}</b></div>
      ${s.avg_rating != null ? `<div class="stat-row"><span>Средняя оценка</span><b>${s.avg_rating.toFixed(1)} ★</b></div>` : ''}
    </div>
    ${block('По типам чая', s.by_tea_type)}
    ${block('По названиям', s.by_tea_name)}
    ${block('По посуде', s.by_vessel)}
    ${block('По местам', s.by_location)}
    ${block('По настроению', s.by_mood)}
    ${block('По способу заваривания', s.by_brew_method)}
    ${block('По времени суток', s.by_hour)}
    ${block('Итоги по месяцам', s.by_month)}
    ${block('Итоги по годам', s.by_year)}
  `;
}

async function loadUsers(){
  const q = document.getElementById('user_search')?.value || '';
  let users = [];
  try {
    const r = await fetch('/api/users?q=' + encodeURIComponent(q), { headers: headers() });
    if (r.ok) users = await r.json();
  } catch (e) {}
  if (!Array.isArray(users)) users = [];
  document.getElementById('users_list').innerHTML = users.length
    ? users.map(u => `
        <div class="item row">
          <div style="flex:1" onclick="openProfile(${u.id})">
            <div class="tea-name">${esc(u.first_name || u.username || 'Пользователь')}${u.is_owner ? ' 👑' : ''}</div>
            <div class="muted">@${esc(u.username || '—')}</div>
          </div>
          ${CURRENT_USER.is_owner ? `<button class="del-btn" onclick="event.stopPropagation(); deleteUser(${u.id}, '${esc((u.first_name || u.username || 'пользователя').replace(/'/g,"\\'"))}')" title="Удалить пользователя">🗑</button>` : ''}
          <div class="muted" style="cursor:pointer" onclick="openProfile(${u.id})">${u.public_sessions} 🍵 ›</div>
        </div>`).join('')
    : '<div class="empty">Никого не нашёл</div>';
}

async function openProfile(uid){
  profileUid = uid;
  closeDetailModal();
  const r = await fetch(`/api/users/${uid}`, { headers: headers() });
  if (!r.ok) return alert('Не удалось открыть профиль');
  const p = await r.json();
  cacheSessions(p.sessions);
  const canDelUser = CURRENT_USER.is_owner;
  const uname = p.user.first_name || p.user.username || 'Пользователь';
  document.getElementById('prof_title').textContent = uname;
  document.getElementById('profile_body').innerHTML = `
    <div class="stat-row"><span>Всего чаепитий</span><b>${p.stats.total}</b></div>
    <div class="stat-row"><span>Средняя длительность</span><b>${fmtDur(p.stats.avg_duration_seconds)}</b></div>
    ${p.stats.avg_rating != null ? `<div class="stat-row"><span>Средняя оценка</span><b>${p.stats.avg_rating.toFixed(1)} ★</b></div>` : ''}
    ${canDelUser ? `<button class="btn danger" onclick="deleteUser(${p.user.id}, '${esc(uname.replace(/'/g,"\\'"))}')">🗑 Удалить пользователя</button>` : ''}
    <div class="divider"></div>
    ${p.sessions.length ? p.sessions.map(sessionCard).join('') : '<div class="empty">Нет публичных чаепитий</div>'}
  `;
  document.getElementById('profile_modal').classList.add('show');
}

function closeProfile(){
  document.getElementById('profile_modal').classList.remove('show');
  profileUid = null;
}

async function deleteUser(uid, name){
  if (!confirm(`Удалить пользователя «${name}» и все его чаепития?`)) return;
  const r = await fetch(`/api/users/${uid}`, {method: 'DELETE', headers: headers()});
  if (!r.ok) {
    const txt = await r.text();
    return alert('Не удалось удалить пользователя: ' + txt);
  }
  if (profileUid === uid) closeProfile();
  loadUsers();
  loadAll();
}

function openSessionDetail(id){
  const s = SESSIONS_CACHE[id];
  if (!s) return;
  const brewLines = [];
  if (s.brew_method) brewLines.push(`Способ: ${esc(s.brew_method)}`);
  if (s.brew_temp) brewLines.push(`Температура: ${esc(s.brew_temp)}`);
  if (s.brew_details) brewLines.push(`Детали: ${esc(s.brew_details)}`);
  const photoUrl = s.photo_url || '';

  document.getElementById('detail_content').innerHTML = `
    <div class="card">
      <div class="row">
        <div class="section-title" style="margin:0">Чаепитие</div>
        <button class="btn sec small" style="margin:0" onclick="closeDetailModal()">← Назад</button>
      </div>
      <div class="tea-name" style="font-size:22px;margin-top:10px">${esc(s.tea_name)}</div>
      <div class="muted">${esc(s.tea_type)} · ${esc(s.vessel)}</div>
      <div class="stars" style="justify-content:flex-start;padding:10px 0 0">
        ${[1,2,3,4,5].map(i => `<span class="star ${i <= (s.rating || 0) ? 'on' : ''}" style="font-size:26px;cursor:default">★</span>`).join('')}
      </div>
      ${photoUrl ? `<img src="${esc(photoUrl)}" style="width:100%;border-radius:14px;margin-top:12px;border:1px solid var(--line);cursor:zoom-in" onerror="this.style.display='none'" onclick="openImage('${esc(photoUrl)}')">` : ''}
      <div class="divider"></div>
      <div class="stat-row"><span>Место</span><b>${esc(s.location || '—')}</b></div>
      <div class="stat-row"><span>Настроение</span><b>${esc(s.mood || '—')}</b></div>
      <div class="stat-row"><span>Начало</span><b>${fmtTime(s.started_at)}</b></div>
      <div class="stat-row"><span>Конец</span><b>${s.ended_at ? fmtTime(s.ended_at) : '⏳ идёт'}</b></div>
      <div class="stat-row"><span>Длительность</span><b>${s.ended_at ? fmtDur(s.duration_seconds) : '—'}</b></div>
      ${brewLines.length ? `<div class="divider"></div><div class="muted">Заваривание</div><div style="margin-top:6px;line-height:1.5">${brewLines.join('<br>')}</div>` : ''}
      ${s.notes ? `<div class="divider"></div><div class="muted">Мысли после чаепития</div><div style="margin-top:6px;font-size:16px;line-height:1.45">${esc(s.notes)}</div>` : ''}
      ${s.can_finish ? `<button class="btn" onclick="closeDetailModal(); openFinishModal(SESSIONS_CACHE[${s.id}])">Завершить чаепитие</button>` : ''}
      ${s.can_delete ? `<button class="btn danger" onclick="deleteSession(${s.id})">🗑 Удалить чаепитие</button>` : ''}
    </div>
  `;
  document.getElementById('detail_modal').classList.add('show');
}

function closeDetailModal(){
  document.getElementById('detail_modal').classList.remove('show');
}

async function deleteSession(id){
  if (!confirm('Удалить это чаепитие?')) return;
  const r = await fetch(`/api/sessions/${id}`, {method: 'DELETE', headers: headers()});
  if (!r.ok) {
    const txt = await r.text();
    return alert('Не удалось удалить: ' + txt);
  }
  delete SESSIONS_CACHE[id];
  closeDetailModal();
  if (profileUid) openProfile(profileUid);
  loadAll();
}

function renderSummaryCard(sum) {
  const d = sum.data;
  if (!d) return '<div class="card empty">За этот период нет записей</div>';
  const critHtml = d.criteria.map(c => {
    const most = c.most ? `${esc(c.most.value)} <span class="num">${c.most.count}×</span>` : '—';
    const least = c.least ? `${esc(c.least.value)} <span class="num">${c.least.count}×</span>` : '—';
    return `<div class="crit-row">
      <div class="lbl">${esc(c.label)}</div>
      <div class="val">${most}<small>реже всего: ${least}</small></div>
    </div>`;
  }).join('');
  const photosHtml = d.photos && d.photos.length
    ? `<div class="card"><div class="section-title">Фото периода</div><div class="photo-grid">${d.photos.map(u => `<img src="${esc(u)}" onerror="this.style.display='none'" onclick="openImage('${esc(u)}')">`).join('')}</div></div>`
    : '';
  return `
    <div class="summary-hero">
      <div class="seal2">茶</div>
      <h2>${esc(sum.title)}</h2>
      <div class="totals">Чаепитий: <b>${d.total}</b><br>
      Средняя длительность: <b>${fmtDur(d.avg_duration_seconds)}</b>${d.avg_rating != null ? `<br>Средняя оценка: <b>${d.avg_rating.toFixed(1)} ★</b>` : ''}</div>
    </div>
    <div class="card">
      <div class="section-title">Что чаще и реже всего</div>
      ${critHtml}
    </div>
    ${photosHtml}
    <button class="btn sec" onclick="closeSummary()">Закрыть</button>
  `;
}

function openSummaryModal(html) {
  document.getElementById('summary_content').innerHTML = html;
  document.getElementById('summary_modal').classList.add('show');
}
function closeSummary() {
  document.getElementById('summary_modal').classList.remove('show');
}

async function openMonthSummary() {
  const now = new Date();
  const r = await fetch(`/api/summary/month/${now.getFullYear()}/${now.getMonth()+1}`, { headers: headers() });
  const sum = await r.json();
  openSummaryModal(renderSummaryCard(sum));
}

async function openYearSummary() {
  const now = new Date();
  const r = await fetch(`/api/summary/year/${now.getFullYear()}`, { headers: headers() });
  const sum = await r.json();
  openSummaryModal(renderSummaryCard(sum));
}

async function checkAutoSummaries() {
  try {
    const r = await fetch('/api/summary/auto', { headers: headers() });
    const j = await r.json();
    if (j.summaries && j.summaries.length) {
      const html = j.summaries.map(renderSummaryCard).join('<div style="height:14px"></div>');
      openSummaryModal(html);
    }
  } catch (e) {}
}

function openBackupModal() {
  document.getElementById('backup_modal').classList.add('show');
}
function closeBackupModal() {
  document.getElementById('backup_modal').classList.remove('show');
}

function openImage(url) {
  if (!url) return;
  document.getElementById('img_modal_src').src = url;
  document.getElementById('img_modal').classList.add('show');
}
function closeImage() {
  document.getElementById('img_modal').classList.remove('show');
  document.getElementById('img_modal_src').src = '';
}

async function exportBackup() {
  const r = await fetch('/api/backup/export', {headers: headers()});
  if (!r.ok) { alert('Ошибка экспорта: ' + await r.text()); return; }
  const data = await r.json();
  if (!data.sessions.length && !data.users.length) {
    if (!confirm('В базе нет записей. Скачать пустую копию?')) return;
  }
  const blob = new Blob([JSON.stringify(data)], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  const date = new Date().toISOString().slice(0,10);
  a.download = `tea-diary-backup-${date}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  document.getElementById('backup_status').textContent =
    `Скачано: ${data.sessions.length} чаепитий, ${data.users.length} пользователей, ${Object.keys(data.photos).length} фото`;
}

async function importBackup(inp) {
  const f = inp.files[0]; if (!f) return;
  const text = await f.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { alert('Некорректный JSON: ' + e.message); return; }
  if (!confirm('Импортировать данные? Существующие записи не удалятся, дубликаты будут пропущены.')) return;
  const r = await fetch('/api/backup/import', {
    method: 'POST', headers: headers(), body: JSON.stringify(data)
  });
  if (!r.ok) { alert('Ошибка импорта: ' + await r.text()); return; }
  const j = await r.json();
  document.getElementById('backup_status').textContent =
    `Импортировано: чаепитий ${j.sessions_imported}, пропущено дублей ${j.sessions_skipped}, пользователей ${j.users}, фото ${j.photos}`;
  await loadMe();
  await loadAll();
  inp.value = '';
}

function go(name){
  document.getElementById('profile_modal').classList.remove('show');
  closeDetailModal();
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('page-' + name).classList.add('active');
  const tab = document.querySelector(`.tab[data-tab="${name}"]`);
  if (tab) tab.classList.add('active');
  if (name === 'home' || name === 'mine') loadAll();
  if (name === 'stats') loadStats();
  if (name === 'users') loadUsers();
}

(async function init(){
  await loadMe();
  await fetchOptions();
  await loadAll();
  checkAutoSummaries();
})();
</script>
</body>
</html>"""

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", 8000)))