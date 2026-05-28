# User Service

Independent FastAPI service for registering and authenticating patients, doctors, and admins.

Doctors can register with role `Doctor`, log in, view `/users/profile`, and use the returned JWT with downstream services such as `prescription-service`.

## Run

```bash
cp .env.example .env
pip install -r requirements.txt
PYTHONPATH=. uvicorn src.user_service.main:app --reload --port 8000
```

## Test

```bash
pytest
```

## Docker

```bash
docker compose up --build
```

## Main Endpoints

- `POST /register`
- `POST /login`
- `GET /users/profile`
- `GET /health`
