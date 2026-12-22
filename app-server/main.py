import os
import secrets
import html
import re
from fastapi import FastAPI, Request, Form, Response, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from dotenv import load_dotenv

load_dotenv()

# אפשרויות: vulnerable | partial | secure
SECURITY_LEVEL = os.getenv("SECURITY_LEVEL", "vulnerable").lower()

app = FastAPI(title=f"App Server ({SECURITY_LEVEL})")
templates = Jinja2Templates(directory="templates")

# --- מסד נתונים בזיכרון (לצורך פשטות בהדגמה) ---
users_db = {
    1: {"id": 1, "username": "alice", "password": "123", "email": "alice@example.com", "credits": 100},
    2: {"id": 2, "username": "bob", "password": "123", "email": "bob@example.com", "credits": 50},
}
next_user_id = 3

# sessions[session_id] = {"user_id": int, "csrf_token": str}
sessions = {}
messages_db = [
    {"author": "alice", "content": "ברוכים הבאים ללוח ההודעות!"}
]

def get_current_session(request: Request):
    sid = request.cookies.get("session_id")
    if sid and sid in sessions:
        return sessions[sid]
    return None

def get_current_user(request: Request):
    sess = get_current_session(request)
    if not sess:
        return None
    return users_db.get(sess["user_id"])

# Middleware להוספת כותרות אבטחה בשלב ההקשחה
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    if SECURITY_LEVEL == "secure":
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none';"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
    return response

# --- דפי כניסה והרשמה ---
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "level": SECURITY_LEVEL})

@app.post("/login")
async def login(username: str = Form(...), password: str = Form(...)):
    for uid, u in users_db.items():
        if u["username"] == username and u["password"] == password:
            sid = secrets.token_hex(16)
            sessions[sid] = {
                "user_id": uid,
                "csrf_token": secrets.token_hex(16)
            }
            resp = RedirectResponse(url="/dashboard", status_code=302)
            # הגדרות Cookie לפי שלב האבטחה
            if SECURITY_LEVEL == "secure":
                resp.set_cookie(key="session_id", value=sid, httponly=True, samesite="lax")
            else:
                resp.set_cookie(key="session_id", value=sid, httponly=False)
            return resp
    return HTMLResponse("שם משתמש או סיסמה שגויים <a href='/login'>חזור</a>", status_code=401)

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request, "level": SECURITY_LEVEL})

@app.post("/register")
async def register(username: str = Form(...), password: str = Form(...), email: str = Form(...)):
    global next_user_id
    users_db[next_user_id] = {
        "id": next_user_id,
        "username": username,
        "password": password,
        "email": email,
        "credits": 50
    }
    next_user_id += 1
    return RedirectResponse(url="/login", status_code=302)

@app.post("/logout")
async def logout(request: Request):
    sid = request.cookies.get("session_id")
    if sid in sessions:
        del sessions[sid]
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("session_id")
    return resp

# --- אזור אישי (CSRF + IDOR) ---
@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    sess = get_current_session(request)
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "csrf_token": sess["csrf_token"],
        "level": SECURITY_LEVEL
    })

# 1. חולשת CSRF: שינוי כתובת אימייל
@app.post("/update-email")
async def update_email(
    request: Request,
    email: str = Form(...),
    csrf_token: str = Form(default="")
):
    sess = get_current_session(request)
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    # שלב ב': הגנה חלקית נאיבית (בדיקת Referer רופפת)
    if SECURITY_LEVEL == "partial":
        referer = request.headers.get("referer", "")
        if referer and "localhost:3000" not in referer:
            raise HTTPException(status_code=403, detail="Invalid Referer (Partial Defense)")
        # שים לב: אם אין Referer בכלל (למשל no-referrer) זה עובר!

    # שלב ג': הגנה מלאה עם CSRF Token
    elif SECURITY_LEVEL == "secure":
        if not csrf_token or csrf_token != sess["csrf_token"]:
            raise HTTPException(status_code=403, detail="Invalid CSRF Token")

    user["email"] = email
    return RedirectResponse(url="/dashboard", status_code=302)

# 2. חולשת IDOR: צפייה בפרופיל של משתמש לפי ID
@app.get("/api/profile/{target_user_id}")
async def get_profile(target_user_id: int, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    # שלב א': פגיע לגמרי - כל אחד יכול לקרוא כל user_id
    if SECURITY_LEVEL == "vulnerable":
        target = users_db.get(target_user_id)
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        return target

    # שלב ב': הגנה חלקית - חוסם רק אם אין קוקי או בדיקת כותרת/פרמטר שניתנת לעקיפה
    elif SECURITY_LEVEL == "partial":
        role_override = request.headers.get("X-Role", "")
        if user["id"] != target_user_id and role_override != "admin":
            raise HTTPException(status_code=403, detail="Forbidden (unless X-Role: admin)")
        target = users_db.get(target_user_id)
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        return target

    # שלב ג': הגנה מלאה - אימות בעלות קפדני בצד שרת
    else:
        if user["id"] != target_user_id:
            raise HTTPException(status_code=403, detail="Access denied")
        return {"id": user["id"], "username": user["username"], "email": user["email"], "credits": user["credits"]}

# --- 3. חולשת Stored XSS: לוח הודעות ---
@app.get("/board", response_class=HTMLResponse)
async def board(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse("board.html", {
        "request": request,
        "messages": messages_db,
        "level": SECURITY_LEVEL
    })

@app.post("/board")
async def post_message(request: Request, content: str = Form(...)):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")

    stored_content = content
    if SECURITY_LEVEL == "partial":
        # סינון נאיבי של <script> בלבד (קל לעקיפה עם <img src=x onerror=...>)
        stored_content = re.sub(r"<script.*?>.*?</script>", "", content, flags=re.IGNORECASE | re.DOTALL)
    elif SECURITY_LEVEL == "secure":
        # Escaping מלא בצד שרת
        stored_content = html.escape(content)

    messages_db.append({"author": user["username"], "content": stored_content})
    return RedirectResponse(url="/board", status_code=302)