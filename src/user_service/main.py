from datetime import datetime
from enum import StrEnum

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, EmailStr, Field

from src.common.database import connect, transaction
from src.common.security import create_access_token, current_user, hash_password, verify_password

app = FastAPI(title="User Service", version="1.0.0")


class Role(StrEnum):
    patient = "Patient"
    doctor = "Doctor"
    admin = "Admin"


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    role: Role
    specialization: str | None = Field(default=None, max_length=100)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: Role
    specialization: str | None
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


def init_db() -> None:
    with transaction() as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INT PRIMARY KEY AUTO_INCREMENT,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role ENUM('Patient', 'Doctor', 'Admin') NOT NULL,
                specialization VARCHAR(100),
                created_at VARCHAR(40) NOT NULL
            )
            """
        )


@app.on_event("startup")
def startup() -> None:
    init_db()


def row_to_user(row) -> UserResponse:
    return UserResponse(
        id=row["id"],
        name=row["name"],
        email=row["email"],
        role=row["role"],
        specialization=row["specialization"],
        created_at=row["created_at"],
    )


@app.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest) -> AuthResponse:
    if payload.role != Role.doctor and payload.specialization:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Specialization is only allowed for doctors")

    now = datetime.utcnow().isoformat()
    specialization = payload.specialization if payload.role == Role.doctor else None
    with transaction() as db:
        try:
            cursor = db.execute(
                """
                INSERT INTO users (name, email, password_hash, role, specialization, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    payload.name,
                    payload.email.lower(),
                    hash_password(payload.password),
                    payload.role.value,
                    specialization,
                    now,
                ),
            )
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered") from exc
        row = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()

    user = row_to_user(row)
    token = create_access_token(str(user.id), user.role.value, user.email)
    return AuthResponse(access_token=token, user=user)


@app.post("/login", response_model=AuthResponse)
def login(payload: LoginRequest) -> AuthResponse:
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE email = ?", (payload.email.lower(),)).fetchone()
    if row is None or not verify_password(payload.password, row["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    user = row_to_user(row)
    token = create_access_token(str(user.id), user.role.value, user.email)
    return AuthResponse(access_token=token, user=user)


@app.get("/users/profile", response_model=UserResponse)
def profile(user_claims: dict = Depends(current_user)) -> UserResponse:
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE id = ?", (user_claims["sub"],)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return row_to_user(row)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "user"}
