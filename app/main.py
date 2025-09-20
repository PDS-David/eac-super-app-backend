from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import uvicorn
from datetime import datetime, timedelta
import jwt
import bcrypt
import os
from typing import Optional
import uuid

app = FastAPI(title="EAC Super App", version="1.0.0")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# JWT Configuration
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

# In-memory database for demo (replace with PostgreSQL in production)
users_db = {}
payments_db = {}
access_logs = []

# Default admin user
default_admin = {
    "id": str(uuid.uuid4()),
    "email": "admin@eac.com",
    "username": "admin",
    "password_hash": bcrypt.hashpw("admin123".encode('utf-8'), bcrypt.gensalt()).decode('utf-8'),
    "is_active": True,
    "is_admin": True,
    "payment_verified": True,
    "subscription_expiry": datetime.now() + timedelta(days=365),
    "created_at": datetime.now(),
    "last_login": None
}
users_db[default_admin["email"]] = default_admin

# Models
from pydantic import BaseModel, EmailStr
from datetime import datetime

class UserCreate(BaseModel):
    email: EmailStr
    username: str
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str
    user: dict

class UserResponse(BaseModel):
    id: str
    email: str
    username: str
    is_active: bool
    is_admin: bool
    payment_verified: bool
    subscription_expiry: Optional[datetime]
    created_at: datetime
    last_login: Optional[datetime]

class PaymentVerification(BaseModel):
    user_email: str
    amount: float
    subscription_months: int = 1

# Utility functions
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
        user = users_db.get(email)
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")

def get_admin_user(current_user: dict = Depends(get_current_user)):
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user

# Authentication Routes
@app.post("/auth/register", response_model=dict)
async def register(user: UserCreate, current_admin: dict = Depends(get_admin_user)):
    """Admin-only user registration after payment verification"""
    if user.email in users_db:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    new_user = {
        "id": str(uuid.uuid4()),
        "email": user.email,
        "username": user.username,
        "password_hash": hash_password(user.password),
        "is_active": False,  # Requires payment verification
        "is_admin": False,
        "payment_verified": False,
        "subscription_expiry": None,
        "created_at": datetime.now(),
        "last_login": None
    }
    
    users_db[user.email] = new_user
    
    return {"message": "User created successfully. Awaiting payment verification."}

@app.post("/auth/login", response_model=Token)
async def login(user: UserLogin):
    """User login with JWT token generation"""
    db_user = users_db.get(user.email)
    if not db_user or not verify_password(user.password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    
    if not db_user["is_active"]:
        raise HTTPException(status_code=401, detail="Account not active. Payment verification required.")
    
    # Update last login
    db_user["last_login"] = datetime.now()
    
    # Log access
    access_logs.append({
        "user_id": db_user["id"],
        "app_accessed": "super_app_login",
        "access_time": datetime.now(),
        "ip_address": "127.0.0.1"  # In production, get real IP
    })
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.email}, expires_delta=access_token_expires
    )
    
    user_data = {k: v for k, v in db_user.items() if k != "password_hash"}
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": user_data
    }

@app.get("/auth/me", response_model=UserResponse)
async def get_current_user_info(current_user: dict = Depends(get_current_user)):
    """Get current user information"""
    user_data = {k: v for k, v in current_user.items() if k != "password_hash"}
    return user_data

# Admin Routes
@app.get("/admin/users")
async def get_all_users(current_admin: dict = Depends(get_admin_user)):
    """Get all users for admin management"""
    users_list = []
    for user in users_db.values():
        user_data = {k: v for k, v in user.items() if k != "password_hash"}
        users_list.append(user_data)
    return users_list

@app.post("/admin/verify-payment")
async def verify_payment(payment: PaymentVerification, current_admin: dict = Depends(get_admin_user)):
    """Verify user payment and activate account"""
    user = users_db.get(payment.user_email)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Update user status
    user["payment_verified"] = True
    user["is_active"] = True
    user["subscription_expiry"] = datetime.now() + timedelta(days=30 * payment.subscription_months)
    
    # Log payment
    payment_record = {
        "id": str(uuid.uuid4()),
        "user_id": user["id"],
        "amount": payment.amount,
        "payment_date": datetime.now(),
        "verification_date": datetime.now(),
        "verified_by": current_admin["id"],
        "status": "verified",
        "subscription_months": payment.subscription_months
    }
    payments_db[payment_record["id"]] = payment_record
    
    return {"message": f"Payment verified for {payment.user_email}. Account activated."}

@app.get("/admin/payments")
async def get_payments(current_admin: dict = Depends(get_admin_user)):
    """Get all payment records"""
    return list(payments_db.values())

@app.get("/admin/access-logs")
async def get_access_logs(current_admin: dict = Depends(get_admin_user)):
    """Get user access logs"""
    return access_logs

# User Dashboard Routes
@app.get("/dashboard/apps")
async def get_user_apps(current_user: dict = Depends(get_current_user)):
    """Get available apps for user dashboard"""
    apps = [
        {
            "id": "elsa",
            "name": "ELSA",
            "description": "English Language Skills App",
            "status": "active",
            "url": "https://elsaspeak.com/",
            "icon": "🗣️",
            "category": "Language Learning"
        },
        {
            "id": "app2",
            "name": "App 2",
            "description": "Coming Soon - Educational Content",
            "status": "coming_soon",
            "launch_date": "2025-12-01",
            "icon": "📚",
            "category": "Education"
        },
        {
            "id": "app3",
            "name": "App 3",
            "description": "Coming Soon - Productivity Tools",
            "status": "coming_soon",
            "launch_date": "2026-01-15",
            "icon": "⚡",
            "category": "Productivity"
        }
    ]
    
    # Log dashboard access
    access_logs.append({
        "user_id": current_user["id"],
        "app_accessed": "dashboard",
        "access_time": datetime.now(),
        "ip_address": "127.0.0.1"
    })
    
    return apps

@app.post("/dashboard/access-app/{app_id}")
async def access_app(app_id: str, current_user: dict = Depends(get_current_user)):
    """Log app access and return access details"""
    if app_id == "elsa":
        access_logs.append({
            "user_id": current_user["id"],
            "app_accessed": app_id,
            "access_time": datetime.now(),
            "ip_address": "127.0.0.1"
        })
        return {"message": f"Access granted to {app_id}", "redirect_url": "https://elsaspeak.com/"}
    else:
        return {"message": "App not yet available", "status": "coming_soon"}

# Health check
@app.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": datetime.now()}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)