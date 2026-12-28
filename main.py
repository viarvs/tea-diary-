from datetime import datetime
from typing import Optional
import os, hmac, hashlib, json, time, threading
from urllib.parse import parse_qsl
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel
from sqlmodel import SQLModel, Field, Session, create_engine, select
import httpx, uvicorn

DB_URL = os.getenv("DATABASE_URL", "sqlite:///tea.db")
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if "sqlite" in DB_URL else {})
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
    # Режим разработки в браузере без Telegram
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
        "mood": s.mood, "started_at": s.started_at.isoformat(),
        "ended_at": s.ended_at.isoformat() if s.ended_at else None,
        "duration_seconds": dur, "notes": s.notes,
        "photo_url": s.photo_url, "is_public": s.is_public
    }

def calc_stats(rows):
    total = len(rows)
    if not total:
        return {"total": 0, "avg_duration_seconds": None, "by_tea_type": {}, "by_tea_name": {},
                "by_vessel": {}, "by_location": {}, "by_mood": {}, "by_hour": {}, "by_month": {}, "by_year": {}}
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
        "by_month": dict(sorted(by_month.items())), "by_year": dict(sorted(by_year.items())),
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
    s = TeaSession(
        user_id=u.id, tea_type=body.tea_type, tea_name=body.tea_name,
        vessel=body.vessel, location=body.location, mood=body.mood,
        started_at=body.started_at or datetime.utcnow(),
        ended_at=body.ended_at, notes=body.notes,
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
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id).order_by(TeaSession.started_at.desc())).all()
    return [session_out(s) for s in rows]

@app.get("/api/stats/me")
def my_stats(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id)).all()
    return calc_stats(rows)

@app.get("/api/users")
def list_users(u: User = Depends(current_user), db: Session = Depends(get_db)):
    users = db.exec(select(User).where(User.id != u.id)).all()
    res = []
    for usr in users:
        cnt = len(db.exec(select(TeaSession).where(TeaSession.user_id == usr.id, TeaSession.is_public == True)).all())
        res.append({"id": usr.id, "telegram_id": usr.telegram_id, "username": usr.username,
                    "first_name": usr.first_name, "photo_url": usr.photo_url, "public_sessions": cnt})
    return res

@app.get("/api/users/{uid}")
def user_profile(uid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    usr = db.get(User, uid)
    if not usr:
        raise HTTPException(404)
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == uid, TeaSession.is_public == True).order_by(TeaSession.started_at.desc())).all()
    return {
        "user": {"id": usr.id, "username": usr.username, "first_name": usr.first_name, "photo_url": usr.photo_url},
        "sessions": [session_out(s) for s in rows],
        "stats": calc_stats(rows),
    }

@app.get("/", response_class=HTMLResponse)
def index():
    return MINI_APP_HTML

# === Telegram Bot (long polling в фоне) ===
def bot_worker():
    token = os.getenv("BOT_TOKEN")
    webapp_url = os.getenv("WEBAPP_URL", "")
    if not token or token == "test":
        return
    offset = 0
    while True:
        try:
            r = httpx.get(f"https://api.telegram.org/bot{token}/getUpdates",
                          params={"offset": offset, "timeout": 25}, timeout=35)
            for upd in r.json().get("result", []):
                offset = upd["update_id"] + 1
                msg = upd.get("message")
                if not msg or not msg.get("text"):
                    continue
                if msg["text"].startswith("/start"):
                    chat_id = msg["chat"]["id"]
                    markup = {"inline_keyboard": [[{"text": "🍵 Открыть чайный дневник", "web_app": {"url": webapp_url}}]]} if webapp_url else None
                    httpx.post(f"https://api.telegram.org/bot{token}/sendMessage",
                               json={"chat_id": chat_id, "text": "Нажми кнопку ниже, чтобы открыть дневник:", "reply_markup": markup})
        except Exception as e:
            time.sleep(3)

threading.Thread(target=bot_worker, daemon=True).start()

MINI_APP_HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Чайный дневник</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
  :root { --bg:#12100e; --card:#1e1b18; --accent:#d4a373; --text:#f5ebe0; --muted:#9c8f82; }
  * { box-sizing:border-box; font-family:-apple-system,system-ui,sans-serif; }
  body { margin:0; background:var(--bg); color:var(--text); padding-bottom:74px; }
  header { padding:14px 16px; font-size:20px; font-weight:700; color:var(--accent); }
  .page { display:none; padding:0 14px; }
  .page.active { display:block; }
  .card { background:var(--card); border-radius:14px; padding:14px; margin-bottom:12px; }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
  input, select, textarea { width:100%; padding:10px; border-radius:10px; border:1px solid #332d27; background:#141210; color:var(--text); font-size:15px; }
  .chips { display:flex; flex-wrap:wrap; gap:6px; margin-top:6px; }
  .chip { padding:7px 11px; border-radius:20px; background:#2a241f; color:var(--text); font-size:13px; border:none; }
  .chip.sel { background:var(--accent); color:#12100e; font-weight:600; }
  .btn { width:100%; padding:13px; border-radius:12px; border:none; background:var(--accent); color:#12100e; font-weight:700; font-size:16px; margin-top:12px; }
  .btn.sec { background:#2a241f; color:var(--text); }
  .tabs { position:fixed; bottom:0; left:0; right:0; display:flex; background:#1a1714; border-top:1px solid #2c2621; padding:6px 4px; }
  .tab { flex:1; text-align:center; padding:8px 2px; font-size:11px; color:var(--muted); background:none; border:none; }
  .tab.active { color:var(--accent); font-weight:700; }
  .item { background:var(--card); border-radius:12px; padding:12px; margin-bottom:10px; }
  .item img { width:100%; border-radius:10px; margin-top:8px; max-height:220px; object-fit:cover; }
  .row { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .muted { color:var(--muted); font-size:12px; }
  .stat-row { display:flex; justify-content:space-between; padding:6px 0; border-bottom:1px solid #2a241f; font-size:14px; }
  .bar { height:8px; background:var(--accent); border-radius:4px; }
</style>
</head>
<body>
<header>🍵 Чайный дневник</header>

<div id="page-new" class="page active">
  <div class="card">
    <label>Тип чая</label>
    <div class="chips" id="tea_types"></div>
    <label>Название чая</label>
    <input id="tea_name" placeholder="Например, Да Хун Пао">
    <label>Посуда</label>
    <div class="chips" id="vessels"></div>
    <label>Место</label>
    <input id="location" placeholder="Дом / чайная / парк">
    <label>Настроение</label>
    <div class="chips" id="moods"></div>
    <label>Режим записи</label>
    <select id="mode" onchange="toggleMode()">
      <option value="now">Пью сейчас (запустить таймер)</option>
      <option value="done">Уже попил (указать время)</option>
    </select>
    <div id="done_times" style="display:none">
      <label>Начало</label><input id="started_at" type="datetime-local">
      <label>Конец</label><input id="ended_at" type="datetime-local">
    </div>
    <label>Заметка</label>
    <textarea id="notes" rows="2" placeholder="Вкус, проливы, мысли..."></textarea>
    <label>Фото</label>
    <input id="photo" type="file" accept="image/*" onchange="uploadPhoto(this)">
    <div id="photo_preview"></div>
    <button class="btn" onclick="saveSession()">Сохранить чаепитие</button>
  </div>
</div>

<div id="page-mine" class="page">
  <div id="active_box"></div>
  <div id="mine_list"></div>
</div>

<div id="page-stats" class="page">
  <div id="stats_box"></div>
</div>

<div id="page-users" class="page">
  <div id="users_list"></div>
  <div id="profile_box"></div>
</div>

<div class="tabs">
  <button class="tab active" onclick="go('new',this)">➕ Новое</button>
  <button class="tab" onclick="go('mine',this)">📋 Мои</button>
  <button class="tab" onclick="go('stats',this)">📊 Статы</button>
  <button class="tab" onclick="go('users',this)">👥 Люди</button>
</div>

<script>
const tg = window.Telegram?.WebApp;
if (tg) { tg.ready(); tg.expand(); }
const headers = () => {
  const h = {"Content-Type":"application/json"};
  if (tg && tg.initData) h["X-Init-Data"] = tg.initData;
  return h;
};
const TYPES = ["Зелёный","Белый","Улун","Красный","Пуэр","Тёмный улун","Травяной"];
const VESSELS = ["Исинский чайник","Гайвань","Глиняный чайник","Колба/Типодан","Пиала","Другое"];
const MOODS = ["Спокойствие","Бодрость","Медитация","Уют","Компания","Вдохновение"];
const sel = {tea_type:TYPES[0], vessel:VESSELS[0], mood:MOODS[0], photo_url:null};

function renderChips(id, arr, key) {
  const box = document.getElementById(id);
  box.innerHTML = arr.map(v => `<button class="chip ${sel[key]===v?'sel':''}" onclick="pick('${key}','${v}')">${v}</button>`).join('');
}
function pick(k, v){ sel[k]=v; renderChips(k==='tea_type'?'tea_types':k==='vessel'?'vessels':'moods', k==='tea_type'?TYPES:k==='vessel'?VESSELS:MOODS, k); }
renderChips('tea_types', TYPES, 'tea_type');
renderChips('vessels', VESSELS, 'vessel');
renderChips('moods', MOODS, 'mood');

function toggleMode(){
  document.getElementById('done_times').style.display = document.getElementById('mode').value==='done'?'block':'none';
}

async function uploadPhoto(inp){
  const f = inp.files[0]; if(!f) return;
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/upload', {method:'POST', body:fd});
  const j = await r.json();
  sel.photo_url = j.url;
  document.getElementById('photo_preview').innerHTML = `<img src="${j.url}" style="width:100%;border-radius:10px;margin-top:8px">`;
}

async function saveSession(){
  const mode = document.getElementById('mode').value;
  const body = {
    tea_type: sel.tea_type, tea_name: document.getElementById('tea_name').value || sel.tea_type,
    vessel: sel.vessel, location: document.getElementById('location').value || 'Дом',
    mood: sel.mood, notes: document.getElementById('notes').value || null,
    photo_url: sel.photo_url, is_public: true
  };
  if (mode==='done') {
    const s = document.getElementById('started_at').value;
    const e = document.getElementById('ended_at').value;
    if (!s || !e) return alert('Укажи начало и конец');
    body.started_at = new Date(s).toISOString();
    body.ended_at = new Date(e).toISOString();
  }
  const r = await fetch('/api/sessions', {method:'POST', headers:headers(), body:JSON.stringify(body)});
  if(!r.ok) return alert('Ошибка сохранения');
  alert('Записано! 🍵');
  sel.photo_url = null; document.getElementById('photo_preview').innerHTML='';
  go('mine', document.querySelectorAll('.tab')[1]);
}

async function finishSession(id){
  await fetch(`/api/sessions/${id}/finish`, {method:'POST', headers:headers()});
  loadMine();
}

function fmtDur(sec){
  if(sec==null) return 'идёт...';
  const m = Math.floor(sec/60); return m < 60 ? `${m} мин` : `${Math.floor(m/60)} ч ${m%60} мин`;
}

async function loadMine(){
  const r = await fetch('/api/sessions/mine', {headers:headers()});
  const rows = await r.json();
  const active = rows.filter(x=>!x.ended_at);
  const done = rows.filter(x=>x.ended_at);
  document.getElementById('active_box').innerHTML = active.map(s=>`
    <div class="item" style="border:1px solid var(--accent)">
      <div class="row"><b>⏳ ${s.tea_name}</b><span class="muted">${s.tea_type}</span></div>
      <div class="muted">${s.vessel} · ${s.location} · ${s.mood}</div>
      <button class="btn" onclick="finishSession(${s.id})">Закончить чаепитие</button>
    </div>`).join('');
  document.getElementById('mine_list').innerHTML = done.map(s=>`
    <div class="item">
      <div class="row"><b>${s.tea_name}</b><span class="muted">${fmtDur(s.duration_seconds)}</span></div>
      <div class="muted">${s.tea_type} · ${s.vessel} · ${s.location} · ${s.mood}</div>
      <div class="muted">${new Date(s.started_at).toLocaleString('ru-RU')}</div>
      ${s.notes?`<div style="margin-top:6px;font-size:14px">${s.notes}</div>`:''}
      ${s.photo_url?`<img src="${s.photo_url}">`:''}
    </div>`).join('') || '<div class="muted">Пока нет завершённых чаепитий</div>';
}

async function loadStats(){
  const r = await fetch('/api/stats/me', {headers:headers()});
  const s = await r.json();
  if(!s.total){ document.getElementById('stats_box').innerHTML='<div class="muted">Нет данных для статистики</div>'; return; }
  const block = (title, obj) => {
    const entries = Object.entries(obj||{});
    const max = Math.max(...entries.map(e=>e[1]), 1);
    return `<div class="card"><b>${title}</b><div style="margin-top:8px">` +
      entries.slice(0,6).map(([k,v])=>`<div class="stat-row"><span>${k}</span><span>${v}</span></div><div class="bar" style="width:${v/max*100}%"></div>`).join('') +
      `</div></div>`;
  };
  document.getElementById('stats_box').innerHTML = `
    <div class="card">
      <div class="stat-row"><b>Всего чаепитий</b><b>${s.total}</b></div>
      <div class="stat-row"><span>Средняя длительность</span><span>${fmtDur(s.avg_duration_seconds)}</span></div>
    </div>
    ${block('По типам чая', s.by_tea_type)}
    ${block('По посуде', s.by_vessel)}
    ${block('По местам', s.by_location)}
    ${block('По настроению', s.by_mood)}
    ${block('По часам', s.by_hour)}
    ${block('Итоги по месяцам', s.by_month)}
    ${block('Итоги по годам', s.by_year)}
  `;
}

async function loadUsers(){
  const r = await fetch('/api/users', {headers:headers()});
  const users = await r.json();
  document.getElementById('users_list').innerHTML = users.length ? users.map(u=>`
    <div class="item row" onclick="openProfile(${u.id})">
      <div><b>${u.first_name || u.username || 'Чайник'}</b><div class="muted">@${u.username||''}</div></div>
      <div class="muted">${u.public_sessions} чаепитий ›</div>
    </div>`).join('') : '<div class="muted">Пока других пользователей нет</div>';
}

async function openProfile(uid){
  const r = await fetch(`/api/users/${uid}`, {headers:headers()});
  const p = await r.json();
  document.getElementById('profile_box').innerHTML = `
    <div class="card"><b>${p.user.first_name || p.user.username}</b> — всего ${p.stats.total} чаепитий</div>
    ${p.sessions.map(s=>`<div class="item"><b>${s.tea_name}</b> (${s.tea_type}) · ${fmtDur(s.duration_seconds)}<div class="muted">${s.vessel} · ${s.location}</div>${s.photo_url?`<img src="${s.photo_url}">`:''}</div>`).join('')}
  `;
  document.getElementById('profile_box').scrollIntoView();
}

function go(name, btn){
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('page-'+name).classList.add('active');
  btn.classList.add('active');
  if(name==='mine') loadMine();
  if(name==='stats') loadStats();
  if(name==='users') loadUsers();
}
loadMine();
</script>
</body>
</html>"""

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", 8000)))