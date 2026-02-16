from fastapi import Request, HTTPException
from src.database.redis_client import get_redis
import time

class RateLimiter:
    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window

    async def __call__(self, request: Request):
        redis = await get_redis()
        # Key: rate_limit:{ip}:{path}:{epoch_window}
        # Using a fixed window approach for performance at 10k RPM
        
        if request.client:
            client_ip = request.client.host
        else:
            client_ip = "127.0.0.1" # Fallback for tests or unknown sources
            
        path = request.url.path
        current_window = int(time.time() // self.window)
        
        key = f"rate_limit:{client_ip}:{path}:{current_window}"
        
        # Pipeline execution for atomicity and speed
        async with redis.pipeline() as pipe:
            try:
                pipe.incr(key)
                pipe.expire(key, self.window + 1) # Set expiry slightly longer than window
                result = await pipe.execute()
                request_count = result[0]
                
                if request_count > self.limit:
                    raise HTTPException(status_code=429, detail="Rate limit exceeded")
                    
            except Exception as e:
                # Fail open logic: If Redis fails, log it and allow traffic
                print(f"Rate limit check failed: {e}")
                pass
                
        return True
