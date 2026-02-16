from fastapi import FastAPI
from contextlib import asynccontextmanager
from src.config import settings
from src.database.redis_client import get_redis

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Check Redis connection
    redis = await get_redis()
    try:
        await redis.ping()
        print("Connected to Redis")
    except Exception as e:
        print(f"Failed to connect to Redis: {e}")
    yield
    # Shutdown: Close connections if needed
    await redis.close()

app = FastAPI(
    title=settings.APP_NAME,
    lifespan=lifespan
)

from fastapi import Depends
from src.middleware.rate_limiter import RateLimiter

from src.api.routes import router as fraud_router

app.include_router(fraud_router, prefix="/v1")

@app.get("/health", dependencies=[Depends(RateLimiter(limit=10, window=60))])
async def health_check():
    redis = await get_redis()
    try:
        await redis.ping()
        redis_status = "ok"
    except:
        redis_status = "error"
        
    return {
        "status": "ok", 
        "redis": redis_status
    }
