from fastapi.testclient import TestClient

from src.common.security import create_access_token, decode_access_token, hash_password, verify_password
from src.user_service.main import app


def test_health():
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "user"}


def test_password_hash_and_doctor_token_round_trip():
    hashed = hash_password("Password123")
    assert verify_password("Password123", hashed)

    token = create_access_token("2", "Doctor", "doctor@example.com")
    payload = decode_access_token(token)

    assert payload["sub"] == "2"
    assert payload["role"] == "Doctor"
    assert payload["email"] == "doctor@example.com"
