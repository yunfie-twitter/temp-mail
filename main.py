from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from authlib.integrations.starlette_client import OAuth
from starlette.middleware.sessions import SessionMiddleware
from dotenv import load_dotenv
import sqlite3, secrets, re, os, json, logging
from datetime import datetime, timedelta
import random
import string

# ----------------------------
# ロギング設定
# ----------------------------
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ----------------------------
# .env 読み込み
# ----------------------------
load_dotenv()
DB = os.getenv("DB_PATH", "mail.db")
SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_TO_SECRET")
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
TEMP_DOMAINS = ["q-letter.xyz"]

# ----------------------------
# FastAPI + Session
# ----------------------------
app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)

# 静的ファイルをマウント
app.mount("/static", StaticFiles(directory="static"), name="static")

# ----------------------------
# OAuth設定
# ----------------------------
oauth = OAuth()
oauth.register(
    name="google",
    client_id=GOOGLE_CLIENT_ID,
    client_secret=GOOGLE_CLIENT_SECRET,
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"}
)

# ----------------------------
# DB接続/初期化
# ----------------------------
def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS mails (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender TEXT,
        recipient TEXT,
        subject TEXT,
        raw TEXT,
        otp TEXT,
        user_id INTEGER,
        created_at TEXT
    )
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        is_verified INTEGER DEFAULT 0,
        temp_token TEXT,
        token_expire TEXT,
        created_at TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()

# ----------------------------
# OTP抽出
# ----------------------------
def extract_otp(text):
    if not text: return None
    m = re.search(r"\b\d{4,8}\b", text)
    return m.group() if m else None

# ----------------------------
# 一時トークン
# ----------------------------
def create_temp_token(email: str, expire_hours: int = 1):
    token = secrets.token_urlsafe(16)
    expire_time = datetime.utcnow() + timedelta(hours=expire_hours)
    conn = db()
    cur = conn.cursor()
    cur.execute("""
    INSERT OR REPLACE INTO users (email, temp_token, token_expire, created_at)
    VALUES (?, ?, ?, COALESCE((SELECT created_at FROM users WHERE email=?), ?))
    """, (email, token, expire_time.isoformat(), email, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()
    return token

def verify_temp_token(token: str):
    conn = db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE temp_token=? AND token_expire>?", (token, datetime.utcnow().isoformat()))
    user = cur.fetchone()
    conn.close()
    return user

# ----------------------------
# ルートパス - HTMLを返す
# ----------------------------
@app.get("/")
async def home():
    return FileResponse("static/index.html")

# ----------------------------
# 一時トークンログイン
# ----------------------------
@app.post("/login/temp")
async def login_temp(request: Request):
    data = await request.json()
    email = data.get("email")
    if not email:
        raise HTTPException(400, "email required")
    token = create_temp_token(email)
    logger.info(f"Temp token created for email: {email}")
    return {"temp_token": token, "expires_in": 3600}

@app.get("/me")
async def me(token: str):
    user = verify_temp_token(token)
    if not user:
        raise HTTPException(401, "invalid or expired token")
    return {"id": user["id"], "email": user["email"], "is_verified": user["is_verified"]}

# ----------------------------
# Google OAuth
# ----------------------------
@app.get("/login/google")
async def login_google(request: Request):
    redirect_uri = request.url_for("auth_google")
    return await oauth.google.authorize_redirect(request, redirect_uri)

@app.get("/auth/google")
async def auth_google(request: Request):
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo") or await oauth.google.parse_id_token(request, token)
    email = userinfo.get("email")
    if not email: 
        raise HTTPException(400, "no email from Google")
    
    conn = db()
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO users (email, is_verified, created_at)
    VALUES (?, 1, ?)
    ON CONFLICT(email) DO UPDATE SET is_verified=1
    """, (email, datetime.utcnow().isoformat()))
    conn.commit()
    
    # 一時トークンを生成
    temp_token = create_temp_token(email, expire_hours=24)
    
    conn.close()
    
    # トークンとメールアドレスをURLパラメータとして渡す
    return RedirectResponse(url=f"/?token={temp_token}&email={email}", status_code=303)

@app.post("/upgrade/google")
async def upgrade_to_google(request: Request):
    data = await request.json()
    temp_token = data.get("temp_token")
    user = verify_temp_token(temp_token)
    if not user:
        raise HTTPException(401, "invalid temp token")
    conn = db()
    cur = conn.cursor()
    cur.execute("UPDATE users SET is_verified=1, temp_token=NULL, token_expire=NULL WHERE id=?", (user["id"],))
    conn.commit()
    conn.close()
    return {"status": "upgraded", "email": user["email"]}

# ----------------------------
# メールAPI（Worker → temp_token 付き）
# ----------------------------
@app.post("/mail")
async def receive_mail(request: Request):
    data = await request.json()
    sender = data.get("from")
    recipient = data.get("to")
    subject = data.get("subject")
    raw = data.get("raw")
    temp_token = data.get("temp_token")
    user = verify_temp_token(temp_token) if temp_token else None
    user_id = user["id"] if user else None
    otp = extract_otp(raw)
    conn = db()
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO mails (sender, recipient, subject, raw, otp, user_id, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (sender, recipient, subject, raw, otp, user_id, datetime.utcnow().isoformat()))
    conn.commit()
    mail_id = cur.lastrowid
    conn.close()
    logger.info(f"Mail received: {mail_id} from {sender} to {recipient}")
    return {"status":"ok", "id": mail_id, "otp": otp, "user_id": user_id}

# ----------------------------
# メール取得
# ----------------------------
@app.get("/inbox/{address}")
def inbox(address: str):
    conn = db()
    cur = conn.cursor()
    cur.execute("SELECT id, sender, subject, created_at, user_id FROM mails WHERE recipient=? ORDER BY id DESC", (address,))
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.get("/latest/{address}")
def latest(address: str):
    conn = db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM mails WHERE recipient=? ORDER BY id DESC LIMIT 1", (address,))
    row = cur.fetchone()
    conn.close()
    if not row: raise HTTPException(404, "mail not found")
    return dict(row)

@app.get("/mail/{mail_id}")
def get_mail(mail_id: int):
    conn = db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM mails WHERE id=?", (mail_id,))
    row = cur.fetchone()
    conn.close()
    if not row: raise HTTPException(404, "mail not found")
    return dict(row)

@app.delete("/expire")
def expire(hours: int = 24):
    limit = datetime.utcnow() - timedelta(hours=hours)
    conn = db()
    cur = conn.cursor()
    cur.execute("DELETE FROM mails WHERE created_at < ?", (limit.isoformat(),))
    deleted = cur.rowcount
    conn.commit()
    conn.close()
    logger.info(f"Expired {deleted} mails older than {hours} hours")
    return {"deleted": deleted}

# ----------------------------
# メールアドレス生成
# ----------------------------
@app.post("/generate_email")
async def generate_email(request: Request):
    body = await request.body()
    
    if not body:
        logger.warning("Empty request body received")
        raise HTTPException(400, "Request body is empty")
    
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        logger.error(f"JSON decode error: {e}")
        raise HTTPException(400, "Invalid JSON body")
    
    temp_token = data.get("temp_token")
    if not temp_token:
        logger.warning("temp_token missing in request")
        raise HTTPException(400, "temp_token is required")
    
    user = verify_temp_token(temp_token)
    if not user:
        logger.warning(f"Invalid temp_token: {temp_token}")
        raise HTTPException(401, "invalid temp token")

    local_part = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))
    domain = random.choice(TEMP_DOMAINS)
    email_address = f"{local_part}@{domain}"
    
    logger.info(f"Generated email: {email_address} for user_id: {user['id']}")
    return {"email": email_address, "user_id": user["id"]}
