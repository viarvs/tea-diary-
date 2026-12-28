from datetime import datetime
from typing import Optional
import os
from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlmodel import SQLModel, Field, Session, create_engine, select

engine = create_engine("sqlite:///tea.db")

class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    telegram_id: int = Field(index=True, unique=True)
    username: Optional[str] = None
    first_name: Optional[str] = None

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

def current_user(x_init_data: Optional[str] = Header(None, alias="X-Init-Data"), db: Session = Depends(get_db)):
    if os.environ.get("DEV_MODE") == "1" and not x_init_data:
        u = db.exec(select(User)).first()
        if not u:
            u = User(telegram_id=0, first_name="dev")
            db.add(u); db.commit(); db.refresh(u)
        return u
    raise HTTPException(401, "need X-Init-Data")

def to_dict(s: TeaSession):
    dur = int((s.ended_at - s.started_at).total_seconds()) if s.ended_at else None
    return {
        "id": s.id, "tea_type": s.tea_type, "tea_name": s.tea_name,
        "vessel": s.vessel, "location": s.location, "mood": s.mood,
        "started_at": s.started_at, "ended_at": s.ended_at,
        "duration_seconds": dur, "notes": s.notes,
        "photo_url": s.photo_url, "is_public": s.is_public
    }

app = FastAPI(title="Tea Diary API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def init():
    SQLModel.metadata.create_all(engine)

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/api/sessions")
def create_session(body: SessionCreate, u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = TeaSession(
        user_id=u.id, tea_type=body.tea_type, tea_name=body.tea_name,
        vessel=body.vessel, location=body.location, mood=body.mood,
        started_at=body.started_at or datetime.utcnow(),
        ended_at=body.ended_at, notes=body.notes,
        photo_url=body.photo_url, is_public=body.is_public
    )
    db.add(s); db.commit(); db.refresh(s)
    return to_dict(s)

@app.post("/api/sessions/{sid}/finish")
def finish_session(sid: int, u: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(TeaSession, sid)
    if not s or s.user_id != u.id:
        raise HTTPException(404)
    s.ended_at = datetime.utcnow()
    db.add(s); db.commit(); db.refresh(s)
    return to_dict(s)

@app.get("/api/sessions/mine")
def my_sessions(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id).order_by(TeaSession.started_at.desc())).all()
    return [to_dict(s) for s in rows]

@app.get("/api/stats/me")
def my_stats(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.exec(select(TeaSession).where(TeaSession.user_id == u.id)).all()
    total = len(rows)
    if not total:
        return {"total": 0}
    def cnt(k):
        c = {}
        for s in rows:
            v = getattr(s, k)
            c[v] = c.get(v, 0) + 1
        return dict(sorted(c.items(), key=lambda x: -x[1]))
    durs = [int((s.ended_at - s.started_at).total_seconds()) for s in rows if s.ended_at]
    by_hour, by_weekday, by_month = {}, {}, {}
    for s in rows:
        by_hour[str(s.started_at.hour)] = by_hour.get(str(s.started_at.hour), 0) + 1
        by_weekday[str(s.started_at.weekday())] = by_weekday.get(str(s.started_at.weekday()), 0) + 1
        m = s.started_at.strftime("%Y-%m")
        by_month[m] = by_month.get(m, 0) + 1
    return {
        "total": total,
        "avg_duration_seconds": (sum(durs)/len(durs)) if durs else None,
        "by_tea_type": cnt("tea_type"), "by_tea_name": cnt("tea_name"),
        "by_vessel": cnt("vessel"), "by_location": cnt("location"),
        "by_mood": cnt("mood"), "by_hour": by_hour,
        "by_weekday": by_weekday, "by_month": by_month
    }