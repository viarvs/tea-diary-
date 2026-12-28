from datetime import datetime, timezone
from typing import Optional
import os, hmac, hashlib, time, threading
from urllib.parse import parse_qsl
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from sqlmodel import SQLModel, Field, Session, create_engine, select
import httpx, uvicorn

DB_URL = os.getenv("DATABASE_URL", "sqlite:///tea.db")
engine = create_engine(
    DB_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DB_URL else {}
)
os.makedirs("uploads", exist_ok=True)

class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    telegram_id: int = Field(index=True, unique=True)
    username: Optional[str] = None
    first_name: Optional[str] = None
    photo_url: Optional[str] = None

class TeaSession(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    tea_type: str
    tea_name: str
    vessel: str
    location: str
    mood: str
    started_at: datetime
    ended_at: Optional[datetime] = None
    notes: Optional[str] = None
    photo_url: Optional[str] = None
    is_public: bool = True

class SessionCreate(BaseModel):
    tea_type: str
    tea_name: str
    vessel: str
    location: str
    mood: str
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    notes: Optional[str] = None
    photo_url: Optional[str] = None
    is_public: bool = True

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

def current_user(
    x_init_data: Optional[str] = Header(None, alias="X-Init-Data"),
    db: Session = Depends(get_db),
) -> User:
    token = os.getenv("BOT_TOKEN", "test")
    if x_init_data:
        data = verify_init_data(x_init_data, token)
        tg_id = int(data["id"])
        u = db.exec(select(User).where(User.telegram_id == tg_id)).first()
        if not u:
            u = User(
                telegram_id=tg_id,
                username=data.get("username"),
                first_name=data.get("first_name"),
                photo_url=data.get("photo_url"),
            )
            db.add(u); db.commit(); db.refresh(u)
        return u
    if os.getenv("DEV_MODE", "1") == "1":
        u = db.exec(select(User).where(User.telegram_id == 0)).first()
        if not u:
            u = User(telegram_id=0, first_name="Тестер", username="dev")
            db.add(u); db.commit(); db.refresh(u)
        return u
    raise HTTPException(401, "Открой через Telegram")

def session_out(s: TeaSession):
    dur = int((s.ended_at - s.started_at).total_seconds()) if s.ended_at else None
    return {
        "id": s.id, "user_id": s.user_id, "tea_type": s.tea_type,
        "tea_name": s.tea_name, "vessel": s.vessel, "location": s.location,
        "mood": s.mood, "started_at": iso_utc(s.started_at),
        "ended_at": iso_utc(s.ended_at),
        "duration_seconds": dur, "notes": s.notes,
        "photo_url": s.photo_url, "is_public": s.is_public,
    }

def calc_stats(rows):
    total = len(rows)
    if not total:
        return {
            "total": 0, "avg_duration_seconds": None, "by_tea_type": {},
            "by_tea_name": {}, "by_vessel": {}, "by_location": {},
            "by_mood": {}, "by_hour": {}, "by_month": {}, "by_year": {},
        }
    def cnt(k):
        c = {}
        for s in rows:
            v = getattr(s, k)
            c[v] = c.get(v, 0) + 1
        return dict(sorted(c.items(), key=lambda x: -x[1]))
    durs = [int((s.ended_at - s.started_at).total_seconds()) for s in rows if s.ended_at]
    by_hour, by_month, by_year = {}, {}, {}
    for s in rows:
        h = f"{s.started_at.hour:02d}:00"
        by_hour[h] = by_hour.get(h, 0) + 1
        m = s.started_at.strftime("%Y-%m")
        by_month[m] = by_month.get(m, 0) + 1
        y = str(s.started_at.year)
        by_year[y] = by_year.get(y, 0) + 1
    return {
        "total": total,
        "avg_duration_seconds": (sum(durs) / len(durs)) if durs else None,
        "by_tea_type": cnt("tea_type"), "by_tea_name": cnt("tea_name"),
        "by_vessel": cnt("vessel"), "by_location": cnt("location"),
        "by_mood": cnt("mood"), "by_hour": dict(sorted(by_hour.items())),
        "by_month": dict(sorted(by_month.items())),
        "by_year": dict(sorted(by_year.items())),
    }

app = FastAPI(title="Tea Diary API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def on_start():
    SQLModel.metadata.create_all(engine)

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/api/upload")
async def upload_photo(file: UploadFile = File(...)):
    ext = os.path.splitext(file.filename or "img.jpg")[1] or ".jpg"
    name = f"{int(time.time()*1000)}{ext}"
    path = os.path.join("uploads", name)
    with open(path, "wb") as f:
        f.write(await file.read())
    return {"url": f"/uploads/{name}"}

@app.get("/uploads/{name}")
def get_upload(name: str):
    p = os.path.join("uploads", name)
    if not os.path.exists(p):
        raise HTTPException(404)
    return FileResponse(p)

@app.post("/api/sessions")
def create_session(body: SessionCreate, u: User = Depends(current_user), db: Session = Depends(get_db)):
    started = to_naive_utc(body.started_at) or datetime.utcnow()
    ended = to_naive_utc(body.ended_at)
    s = TeaSession(
        user_id=u.id, tea_type=body.tea_type, tea_name=body.tea_name,
        vessel=body.vessel, location=body.location, mood=body.mood,
        started_at=started, ended_at=ended, notes=body.notes,
        photo_url=body.photo_url, is_public=body.is_public,
    )
    db.add(s); db.commit(); db.refresh(s)
    return session_out(s)

@app.post("/api/sessions/{sid}/finish")
def finish_session(sid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(TeaSession, sid)
    if not s or s.user_id != u.id:
        raise HTTPException(404)
    s.ended_at = datetime.utcnow()
    db.add(s); db.commit(); db.refresh(s)
    return session_out(s)

@app.delete("/api/sessions/{sid}")
def delete_session(sid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(TeaSession, sid)
    if not s or s.user_id != u.id:
        raise HTTPException(404)
    db.delete(s); db.commit()
    return {"ok": True}

@app.get("/api/sessions/mine")
def my_sessions(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(
        select(TeaSession).where(TeaSession.user_id == u.id)
        .order_by(TeaSession.started_at.desc())
    ).all()
    return [session_out(s) for s in rows]

@app.get("/api/stats/me")
def my_stats(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id)).all()
    return calc_stats(rows)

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
                TeaSession.is_public == True
            )
        ).all())
        res.append({
            "id": usr.id, "telegram_id": usr.telegram_id,
            "username": usr.username, "first_name": usr.first_name,
            "photo_url": usr.photo_url, "public_sessions": cnt,
        })
    return res

@app.get("/api/users/{uid}")
def user_profile(uid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    usr = db.get(User, uid)
    if not usr:
        raise HTTPException(404)
    rows = db.exec(
        select(TeaSession).where(
            TeaSession.user_id == uid,
            TeaSession.is_public == True
        ).order_by(TeaSession.started_at.desc())
    ).all()
    return {
        "user": {
            "id": usr.id, "username": usr.username,
            "first_name": usr.first_name, "photo_url": usr.photo_url,
        },
        "sessions": [session_out(s) for s in rows],
        "stats": calc_stats(rows),
    }

@app.get("/", response_class=HTMLResponse)
def index():
    return MINI_APP_HTML

def bot_worker():
    token = os.getenv("BOT_TOKEN")
    webapp_url = os.getenv("WEBAPP_URL", "")
    if not token or token == "test":
        return
    offset = 0
    while True:
        try:
            r = httpx.get(
                f"https://api.telegram.org/bot{token}/getUpdates",
                params={"offset": offset, "timeout": 25}, timeout=35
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
                        "web_app": {"url": webapp_url}
                    }]]} if webapp_url else None
                    httpx.post(
                        f"https://api.telegram.org/bot{token}/sendMessage",
                        json={
                            "chat_id": chat_id,
                            "text": "Нажми кнопку ниже, чтобы открыть чайный дневник:",
                            "reply_markup": markup,
                        }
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
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@500;600;700&family=Noto+Serif+SC:wght@400;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    --ink: #0c110f;
    --jade: #17241f;
    --jade2: #1f332c;
    --paper: #f3e6ce;
    --gold: #c9a66b;
    --gold2: #e2c58f;
    --red: #b23a2a;
    --red2: #8c261a;
    --muted: #9b8f7d;
    --line: rgba(201,166,107,.25);
  }
  * { box-sizing: border-box; font-family: "Cormorant Garamond", "Noto Serif SC", Georgia, serif; -webkit-tap-highlight-color: transparent; }
  body {
    margin: 0;
    background-color: var(--ink);
    color: var(--paper);
    padding-bottom: 88px;
    min-height: 100vh;
    background-image:
      radial-gradient(circle at 15% 10%, rgba(178,58,42,.16), transparent 35%),
      radial-gradient(circle at 85% 25%, rgba(201,166,107,.12), transparent 40%),
      url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='400' height='300' viewBox='0 0 400 300'%3E%3Cg fill='none' stroke='%23c9a66b' stroke-opacity='0.07' stroke-width='1.2'%3E%3Cpath d='M0 230 Q60 170 120 210 T240 200 T400 220'/%3E%3Cpath d='M0 260 Q80 205 160 240 T320 235 T400 250'/%3E%3Ccircle cx='70' cy='80' r='24'/%3E%3Ccircle cx='320' cy='60' r='18'/%3E%3Cpath d='M40 110 q30 -18 60 0 M270 100 q28 -16 56 0'/%3E%3C/g%3E%3C/svg%3E");
    background-attachment: fixed;
  }
  .wrap { max-width: 520px; margin: 0 auto; padding: 0 14px; }

  .topbar { display: flex; align-items: center; gap: 12px; padding: 16px 4px 8px; }
  .seal {
    width: 44px; height: 44px; border-radius: 10px;
    background: linear-gradient(145deg, var(--red), var(--red2));
    border: 1px solid var(--gold);
    display: flex; align-items: center; justify-content: center;
    font-family: "Noto Serif SC", serif; font-size: 24px; color: #f7ebd5;
    box-shadow: 0 4px 16px rgba(178,58,42,.35), inset 0 0 0 2px rgba(255,255,255,.08);
  }
  .title-block h1 { margin: 0; font-size: 23px; color: var(--gold2); letter-spacing: .5px; font-weight: 700; }
  .title-block .sub { font-size: 12px; color: var(--muted); letter-spacing: 1.5px; text-transform: uppercase; }

  .page { display: none; animation: fade .22s ease; }
  .page.active { display: block; }
  @keyframes fade { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }

  .card {
    background: linear-gradient(160deg, rgba(31,51,44,.92), rgba(18,28,24,.96));
    border: 1px solid var(--line);
    border-radius: 16px;
    padding: 16px;
    margin-bottom: 14px;
    box-shadow: 0 8px 24px rgba(0,0,0,.35), inset 0 1px 0 rgba(226,197,143,.08);
    position: relative;
  }
  .card::before {
    content: ""; position: absolute; inset: 5px; border-radius: 12px;
    border: 1px solid rgba(201,166,107,.1); pointer-events: none;
  }

  .hero-btn {
    width: 100%; display: flex; align-items: center; justify-content: space-between;
    padding: 18px 18px; border-radius: 16px; border: 1px solid rgba(226,197,143,.45);
    background: linear-gradient(135deg, #b23a2a 0%, #8c261a 100%);
    color: #fdf3e2; font-size: 19px; font-weight: 700; letter-spacing: .3px;
    box-shadow: 0 10px 26px rgba(178,58,42,.32), inset 0 1px 0 rgba(255,255,255,.15);
    margin-bottom: 12px; cursor: pointer;
  }
  .hero-btn.secondary {
    background: linear-gradient(135deg, #233a32 0%, #162620 100%);
    border-color: var(--line);
    color: var(--gold2);
    box-shadow: 0 8px 20px rgba(0,0,0,.3);
  }
  .hero-btn .ic { font-size: 22px; opacity: .95; }
  .hero-btn small { display: block; font-size: 12px; font-weight: 400; opacity: .78; margin-top: 2px; }

  .section-title { font-size: 16px; color: var(--gold2); margin: 4px 2px 10px; font-weight: 600; letter-spacing: .4px; }
  label { display: block; font-size: 13px; color: var(--muted); margin: 12px 0 6px; letter-spacing: .4px; }
  input, select, textarea {
    width: 100%; padding: 11px 12px; border-radius: 11px;
    border: 1px solid rgba(201,166,107,.25);
    background: rgba(10,16,13,.85); color: var(--paper); font-size: 16px;
    outline: none;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--gold); }
  input::placeholder, textarea::placeholder { color: #6f6558; }

  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 6px; }
  .chip {
    padding: 9px 13px; border-radius: 11px;
    background: rgba(14,22,19,.85); color: var(--paper);
    border: 1px solid rgba(201,166,107,.22);
    font-size: 14px; cursor: pointer; transition: .15s;
  }
  .chip.sel {
    background: linear-gradient(135deg, var(--gold2), var(--gold));
    color: #1b1610; font-weight: 700; border-color: var(--gold2);
    box-shadow: 0 3px 12px rgba(201,166,107,.3);
  }

  .btn {
    width: 100%; padding: 13px; border-radius: 12px; border: 1px solid rgba(226,197,143,.4);
    background: linear-gradient(135deg, #b23a2a, #8c261a);
    color: #fdf3e2; font-weight: 700; font-size: 17px; margin-top: 12px; cursor: pointer;
    box-shadow: 0 6px 18px rgba(178,58,42,.25);
  }
  .btn.sec {
    background: linear-gradient(135deg, #243a32, #16241f);
    color: var(--gold2); border-color: var(--line); box-shadow: none;
  }
  .btn.small { width: auto; padding: 8px 14px; font-size: 14px; margin-top: 8px; }
  .btn:disabled { opacity: .45; }

  .wizard-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
  .step-info { font-size: 13px; color: var(--muted); letter-spacing: 1px; }
  .progress { height: 4px; background: rgba(201,166,107,.15); border-radius: 4px; margin-top: 8px; overflow: hidden; }
  .progress > div { height: 100%; background: linear-gradient(90deg, var(--red), var(--gold)); transition: width .25s; }

  .tabs {
    position: fixed; bottom: 0; left: 0; right: 0;
    display: flex; justify-content: center; gap: 6px;
    background: rgba(12,17,15,.96); backdrop-filter: blur(10px);
    border-top: 1px solid var(--line);
    padding: 8px 10px calc(8px + env(safe-area-inset-bottom));
  }
  .tab {
    flex: 1; max-width: 110px; text-align: center; padding: 8px 4px;
    font-size: 12px; color: var(--muted); background: transparent;
    border: 1px solid transparent; border-radius: 12px; cursor: pointer;
  }
  .tab.active {
    color: var(--gold2); background: rgba(201,166,107,.12);
    border-color: rgba(201,166,107,.3); font-weight: 700;
  }

  .item {
    background: linear-gradient(160deg, rgba(28,45,38,.9), rgba(16,25,21,.95));
    border: 1px solid rgba(201,166,107,.18);
    border-radius: 14px; padding: 13px; margin-bottom: 11px;
  }
  .item.active-session { border-color: var(--gold); box-shadow: 0 0 0 1px rgba(201,166,107,.35), 0 6px 20px rgba(0,0,0,.35); }
  .item img { width: 100%; border-radius: 10px; margin-top: 9px; max-height: 230px; object-fit: cover; border: 1px solid var(--line); }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .muted { color: var(--muted); font-size: 13px; }
  .tea-name { font-size: 17px; font-weight: 700; color: var(--gold2); }
  .badge {
    font-size: 11px; padding: 3px 8px; border-radius: 20px;
    background: rgba(201,166,107,.14); color: var(--gold2); border: 1px solid rgba(201,166,107,.25);
  }
  .stat-row { display: flex; justify-content: space-between; padding: 7px 0; font-size: 15px; }
  .bar-wrap { height: 6px; background: rgba(255,255,255,.06); border-radius: 4px; overflow: hidden; margin-bottom: 7px; }
  .bar { height: 100%; background: linear-gradient(90deg, var(--red), var(--gold)); border-radius: 4px; }
  .divider { height: 1px; background: var(--line); margin: 12px 0; }
  .empty { text-align: center; color: var(--muted); padding: 24px 10px; font-size: 15px; }
  .search-box { position: relative; margin-bottom: 12px; }
  .search-box input { padding-left: 38px; }
  .search-box::before { content: "🔍"; position: absolute; left: 12px; top: 11px; font-size: 15px; opacity: .6; }
  .timer { font-size: 22px; color: var(--gold2); font-weight: 700; letter-spacing: 1px; }
  .photo-prev { width: 100%; border-radius: 10px; margin-top: 10px; border: 1px solid var(--line); max-height: 220px; object-fit: cover; }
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

  <!-- ГЛАВНАЯ -->
  <div id="page-home" class="page active">
    <div id="home_active"></div>

    <div class="card">
      <div class="section-title">Новое чаепитие</div>
      <button class="hero-btn" onclick="startWizard('now')">
        <div>🍵 Начать чаепитие<small>Запустить таймер прямо сейчас</small></div>
        <span class="ic">›</span>
      </button>
      <button class="hero-btn secondary" onclick="startWizard('done')">
        <div>📜 Добавить чаепитие<small>Если уже попил — указать время</small></div>
        <span class="ic">›</span>
      </button>
    </div>

    <div id="home_overview"></div>
  </div>

  <!-- МОИ -->
  <div id="page-mine" class="page">
    <div class="section-title">Мои чаепития</div>
    <div id="mine_list"></div>
  </div>

  <!-- СТАТЫ -->
  <div id="page-stats" class="page">
    <div class="section-title">Статистика</div>
    <div id="stats_box"></div>
  </div>

  <!-- ЛЮДИ -->
  <div id="page-users" class="page">
    <div class="section-title">Другие чайники</div>
    <div class="search-box">
      <input id="user_search" placeholder="Поиск по нику / имени..." oninput="loadUsers()">
    </div>
    <div id="users_list"></div>
  </div>

  <!-- МАСТЕР (WIZARD) -->
  <div id="page-wizard" class="page">
    <div class="card">
      <div class="wizard-top">
        <div class="step-info" id="wiz_step_info">Шаг 1 из 6</div>
        <button class="btn sec small" onclick="cancelWizard()">✕ Закрыть</button>
      </div>
      <div class="progress"><div id="wiz_progress" style="width:16%"></div></div>
      <div id="wiz_body" style="margin-top:6px"></div>
      <div style="display:flex; gap:10px; margin-top:14px">
        <button id="wiz_back" class="btn sec" onclick="prevStep()">← Назад</button>
        <button id="wiz_next" class="btn" onclick="nextStep()">Далее →</button>
      </div>
    </div>
  </div>
</div>

<!-- ПРОФИЛЬ (оверлей) -->
<div id="profile_modal" class="wrap" style="display:none">
  <div class="card">
    <div class="row">
      <div class="section-title" style="margin:0" id="prof_title"></div>
      <button class="btn sec small" style="margin:0" onclick="closeProfile()">← Назад</button>
    </div>
    <div id="profile_body" style="margin-top:10px"></div>
  </div>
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
const headers = () => {
  const h = {"Content-Type": "application/json"};
  if (tg && tg.initData) h["X-Init-Data"] = tg.initData;
  return h;
};

const TEA_TYPES = ["Зелёный","Белый","Улун","Шен пуэр","Шу пуэр","Красный","Тёмный улун","Травяной","Другое"];
const VESSELS = ["Исинский чайник","Гайвань","Глиняный чайник","Колба/Типодан","Пиала","Другое"];
const LOCATIONS = ["Дом","Чайная","Парк","В гостях","Офис","Другое"];
const MOODS = ["Спокойствие","Медитация","Уют","Бодрость","Компания","Вдохновение","Другое"];

let wiz = null;
let activeTimer = null;

function nowLocalInput(offsetMin = 0) {
  const d = new Date(Date.now() + offsetMin * 60000);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function startWizard(mode) {
  wiz = {
    mode, step: 0,
    tea_type: "", custom_tea_type: "",
    tea_name: "",
    vessel: "", custom_vessel: "",
    location: "", custom_location: "",
    mood: "", custom_mood: "",
    notes: "", photo_url: null,
    started_at: nowLocalInput(0),
    ended_at: nowLocalInput(0),
  };
  renderWizard();
  go('wizard');
}

function cancelWizard() {
  wiz = null;
  go('home');
}

function renderWizard() {
  if (!wiz) return;
  const total = 6;
  document.getElementById('wiz_step_info').textContent = `Шаг ${wiz.step + 1} из ${total}`;
  document.getElementById('wiz_progress').style.width = `${((wiz.step + 1) / total) * 100}%`;
  const body = document.getElementById('wiz_body');
  const back = document.getElementById('wiz_back');
  const next = document.getElementById('wiz_next');
  back.style.visibility = wiz.step === 0 ? 'hidden' : 'visible';
  next.textContent = wiz.step === total - 1 ? (wiz.mode === 'now' ? '🍵 Начать' : '✓ Сохранить') : 'Далее →';

  if (wiz.step === 0) {
    body.innerHTML = `
      <label>Выбери тип чая</label>
      <div class="chips">${TEA_TYPES.map(t => `<button class="chip ${wiz.tea_type===t?'sel':''}" onclick="pickTea('${t}')">${t}</button>`).join('')}</div>
      ${wiz.tea_type==='Другое' ? `<label>Напиши свой тип</label><input id="w_custom_tea" value="${esc(wiz.custom_tea_type)}" placeholder="Например, Габа" oninput="wiz.custom_tea_type=this.value">` : ''}
    `;
  } else if (wiz.step === 1) {
    body.innerHTML = `
      <label>Название чая</label>
      <input id="w_name" value="${esc(wiz.tea_name)}" placeholder="Например, Да Хун Пао" oninput="wiz.tea_name=this.value">
    `;
    setTimeout(()=>document.getElementById('w_name')?.focus(), 100);
  } else if (wiz.step === 2) {
    body.innerHTML = `
      <label>Посуда для заваривания</label>
      <div class="chips">${VESSELS.map(v => `<button class="chip ${wiz.vessel===v?'sel':''}" onclick="pickVessel('${v}')">${v}</button>`).join('')}</div>
      ${wiz.vessel==='Другое' ? `<label>Напиши свою посуду</label><input value="${esc(wiz.custom_vessel)}" placeholder="Например, Котелок" oninput="wiz.custom_vessel=this.value">` : ''}
    `;
  } else if (wiz.step === 3) {
    body.innerHTML = `
      <label>Где пьёшь?</label>
      <div class="chips">${LOCATIONS.map(l => `<button class="chip ${wiz.location===l?'sel':''}" onclick="pickLoc('${l}')">${l}</button>`).join('')}</div>
      ${wiz.location==='Другое' ? `<label>Напиши место</label><input value="${esc(wiz.custom_location)}" placeholder="Например, На балконе" oninput="wiz.custom_location=this.value">` : ''}
    `;
  } else if (wiz.step === 4) {
    body.innerHTML = `
      <label>Настроение</label>
      <div class="chips">${MOODS.map(m => `<button class="chip ${wiz.mood===m?'sel':''}" onclick="pickMood('${m}')">${m}</button>`).join('')}</div>
      ${wiz.mood==='Другое' ? `<label>Напиши настроение</label><input value="${esc(wiz.custom_mood)}" placeholder="Например, Ностальгия" oninput="wiz.custom_mood=this.value">` : ''}
    `;
  } else if (wiz.step === 5) {
    const isDone = wiz.mode === 'done';
    body.innerHTML = `
      ${isDone ? `
        <label>Когда начал</label>
        <input type="datetime-local" id="w_start" value="${wiz.started_at}" onchange="wiz.started_at=this.value">
        <label>Когда закончил</label>
        <input type="datetime-local" id="w_end" value="${wiz.ended_at}" onchange="wiz.ended_at=this.value">
      ` : `
        <label>Время начала</label>
        <input type="datetime-local" id="w_start" value="${wiz.started_at}" onchange="wiz.started_at=this.value">
        <div class="muted" style="margin-top:6px">Таймер пойдёт с этого времени. Закончить можно будет на главной.</div>
      `}
      <label>Заметка о вкусе / проливах</label>
      <textarea rows="3" placeholder="Аромат, вкус, послевкусие..." oninput="wiz.notes=this.value">${esc(wiz.notes)}</textarea>
      <label>Фото</label>
      <input type="file" accept="image/*" onchange="uploadPhoto(this)">
      <div id="w_photo_prev">${wiz.photo_url ? `<img class="photo-prev" src="${wiz.photo_url}">` : ''}</div>
    `;
  }
}

function pickTea(v){ wiz.tea_type = v; renderWizard(); }
function pickVessel(v){ wiz.vessel = v; renderWizard(); }
function pickLoc(v){ wiz.location = v; renderWizard(); }
function pickMood(v){ wiz.mood = v; renderWizard(); }

function prevStep(){ if (wiz && wiz.step > 0) { wiz.step--; renderWizard(); } }

async function nextStep(){
  if (!wiz) return;
  if (wiz.step === 0) {
    if (!wiz.tea_type) return alert('Выбери тип чая');
    if (wiz.tea_type === 'Другое' && !wiz.custom_tea_type.trim()) return alert('Впиши свой тип чая');
  }
  if (wiz.step === 1 && !wiz.tea_name.trim()) return alert('Напиши название чая');
  if (wiz.step === 2) {
    if (!wiz.vessel) return alert('Выбери посуду');
    if (wiz.vessel === 'Другое' && !wiz.custom_vessel.trim()) return alert('Впиши свою посуду');
  }
  if (wiz.step === 3) {
    if (!wiz.location) return alert('Выбери место');
    if (wiz.location === 'Другое' && !wiz.custom_location.trim()) return alert('Впиши своё место');
  }
  if (wiz.step === 4) {
    if (!wiz.mood) return alert('Выбери настроение');
    if (wiz.mood === 'Другое' && !wiz.custom_mood.trim()) return alert('Впиши настроение');
  }
  if (wiz.step < 5) {
    wiz.step++;
    renderWizard();
    return;
  }
  // Финальный шаг
  const finalTea = wiz.tea_type === 'Другое' ? wiz.custom_tea_type.trim() : wiz.tea_type;
  const finalVessel = wiz.vessel === 'Другое' ? wiz.custom_vessel.trim() : wiz.vessel;
  const finalLoc = wiz.location === 'Другое' ? wiz.custom_location.trim() : wiz.location;
  const finalMood = wiz.mood === 'Другое' ? wiz.custom_mood.trim() : wiz.mood;

  const payload = {
    tea_type: finalTea,
    tea_name: wiz.tea_name.trim(),
    vessel: finalVessel,
    location: finalLoc,
    mood: finalMood,
    notes: wiz.notes.trim() || null,
    photo_url: wiz.photo_url,
    is_public: true,
  };
  const startEl = document.getElementById('w_start');
  const endEl = document.getElementById('w_end');
  if (startEl && startEl.value) payload.started_at = new Date(startEl.value).toISOString();
  if (wiz.mode === 'done') {
    if (!endEl || !endEl.value) return alert('Укажи время окончания');
    const endDate = new Date(endEl.value);
    const startDate = payload.started_at ? new Date(payload.started_at) : new Date();
    if (endDate <= startDate) return alert('Конец должен быть позже начала');
    payload.ended_at = endDate.toISOString();
  }

  const r = await fetch('/api/sessions', {
    method: 'POST', headers: headers(), body: JSON.stringify(payload)
  });
  if (!r.ok) return alert('Ошибка сохранения');
  if (tg) tg.HapticFeedback?.notificationOccurred('success');
  wiz = null;
  if (payload.ended_at) {
    go('mine');
  } else {
    go('home');
  }
  loadAll();
}

async function uploadPhoto(inp){
  const f = inp.files[0]; if (!f) return;
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/upload', { method: 'POST', body: fd });
  const j = await r.json();
  wiz.photo_url = j.url;
  document.getElementById('w_photo_prev').innerHTML = `<img class="photo-prev" src="${j.url}">`;
}

async function finishSession(id){
  await fetch(`/api/sessions/${id}/finish`, { method: 'POST', headers: headers() });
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

function renderActiveCard(s){
  return `
    <div class="card item active-session" style="margin-bottom:14px">
      <div class="row">
        <div>
          <div class="tea-name">⏳ ${esc(s.tea_name)}</div>
          <div class="muted">${esc(s.tea_type)} · ${esc(s.vessel)} · ${esc(s.location)}</div>
        </div>
        <div class="timer" id="timer_${s.id}">${fmtDur(liveElapsed(s.started_at))}</div>
      </div>
      <button class="btn" onclick="finishSession(${s.id})">Завершить чаепитие</button>
    </div>`;
}

function sessionCard(s){
  const done = !!s.ended_at;
  return `
    <div class="item">
      <div class="row">
        <div class="tea-name">${esc(s.tea_name)}</div>
        <span class="badge">${done ? fmtDur(s.duration_seconds) : '⏳ идёт'}</span>
      </div>
      <div class="muted" style="margin-top:4px">${esc(s.tea_type)} · ${esc(s.vessel)} · ${esc(s.location)} · ${esc(s.mood)}</div>
      <div class="muted" style="margin-top:2px">${fmtTime(s.started_at)}${s.ended_at ? ' — ' + fmtTime(s.ended_at) : ''}</div>
      ${s.notes ? `<div style="margin-top:8px;font-size:15px;line-height:1.4">${esc(s.notes)}</div>` : ''}
      ${s.photo_url ? `<img src="${esc(s.photo_url)}">` : ''}
      ${!done ? `<button class="btn small" onclick="finishSession(${s.id})">Завершить</button>` : ''}
    </div>`;
}

async function loadAll(){
  const r = await fetch('/api/sessions/mine', { headers: headers() });
  const rows = await r.json();
  const active = rows.filter(x => !x.ended_at);
  const done = rows.filter(x => x.ended_at);

  // Главная: активная сессия + краткая сводка
  document.getElementById('home_active').innerHTML = active.map(renderActiveCard).join('');
  const last = rows[0];
  document.getElementById('home_overview').innerHTML = `
    <div class="card">
      <div class="section-title">Кратко</div>
      <div class="stat-row"><span>Всего записей</span><b>${rows.length}</b></div>
      ${last ? `<div class="divider"></div><div class="muted">Последний чай</div><div class="tea-name" style="margin-top:4px">${esc(last.tea_name)}</div><div class="muted">${esc(last.tea_type)} · ${fmtTime(last.started_at)}</div>` : '<div class="empty">Пока пусто — начни первое чаепитие 🍵</div>'}
    </div>`;

  // Мои
  document.getElementById('mine_list').innerHTML = rows.length
    ? rows.map(s => s.ended_at ? sessionCard(s) : renderActiveCard(s)).join('')
    : '<div class="empty">Записей пока нет</div>';

  // Таймеры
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
  const r = await fetch('/api/stats/me', { headers: headers() });
  const s = await r.json();
  if (!s.total) {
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
    </div>
    ${block('По типам чая', s.by_tea_type)}
    ${block('По названиям', s.by_tea_name)}
    ${block('По посуде', s.by_vessel)}
    ${block('По местам', s.by_location)}
    ${block('По настроению', s.by_mood)}
    ${block('По времени суток', s.by_hour)}
    ${block('Итоги по месяцам', s.by_month)}
    ${block('Итоги по годам', s.by_year)}
  `;
}

async function loadUsers(){
  const q = document.getElementById('user_search')?.value || '';
  const r = await fetch('/api/users?q=' + encodeURIComponent(q), { headers: headers() });
  const users = await r.json();
  document.getElementById('users_list').innerHTML = users.length
    ? users.map(u => `
        <div class="item row" onclick="openProfile(${u.id})" style="cursor:pointer">
          <div>
            <div class="tea-name">${esc(u.first_name || u.username || 'Чайник')}</div>
            <div class="muted">@${esc(u.username || '—')}</div>
          </div>
          <div class="muted">${u.public_sessions} 🍵 ›</div>
        </div>`).join('')
    : '<div class="empty">Никого не нашёл</div>';
}

async function openProfile(uid){
  const r = await fetch(`/api/users/${uid}`, { headers: headers() });
  const p = await r.json();
  document.getElementById('page-users').style.display = 'none';
  document.getElementById('page-home').style.display = 'none';
  document.getElementById('page-mine').style.display = 'none';
  document.getElementById('page-stats').style.display = 'none';
  document.getElementById('page-wizard').style.display = 'none';
  document.getElementById('profile_modal').style.display = 'block';
  document.getElementById('prof_title').textContent = p.user.first_name || p.user.username || 'Профиль';
  document.getElementById('profile_body').innerHTML = `
    <div class="stat-row"><span>Всего чаепитий</span><b>${p.stats.total}</b></div>
    <div class="stat-row"><span>Средняя длительность</span><b>${fmtDur(p.stats.avg_duration_seconds)}</b></div>
    <div class="divider"></div>
    ${p.sessions.length ? p.sessions.map(sessionCard).join('') : '<div class="empty">Нет публичных чаепитий</div>'}
  `;
}

function closeProfile(){
  document.getElementById('profile_modal').style.display = 'none';
  go('users');
}

function go(name){
  // Если открыт профиль — закрываем
  document.getElementById('profile_modal').style.display = 'none';
  document.querySelectorAll('.page').forEach(p => p.style.display = '');
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('page-' + name).classList.add('active');
  const tab = document.querySelector(`.tab[data-tab="${name}"]`);
  if (tab) tab.classList.add('active');
  if (name === 'home' || name === 'mine') loadAll();
  if (name === 'stats') loadStats();
  if (name === 'users') loadUsers();
}

loadAll();
</script>
</body>
</html>"""

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", 8000)))