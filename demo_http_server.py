from datetime import datetime, timezone
from fastapi import FastAPI, Request

app = FastAPI(
    title="DDoS Protection Test Server",
    description="Controlled HTTP server for local DDoS detection testing",
    version="1.0.0",
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = datetime.now(timezone.utc)
    response = await call_next(request)

    print(
        f"{start_time.isoformat()} | "
        f"{request.client.host if request.client else 'unknown'} | "
        f"{request.method} | "
        f"{request.url.path} | "
        f"{response.status_code}"
    )

    return response


@app.get("/")
async def home():
    return {
        "message": "DDoS Protection Test Server is running",
        "status": "online",
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/test")
async def test_endpoint():
    return {
        "message": "HTTP test endpoint working",
        "status": "success",
    }
