import json
from src.database.redis_client import get_redis
from src.config import settings
import time
import os

# Load Lua script
# Adjust path to match Docker environment structure if needed, but relative path is safest locally
SCRIPT_PATH = os.path.join(os.path.dirname(__file__), "../database/scripts/evaluate_risk.lua")

class RiskEngine:
    def __init__(self):
        self.redis = None
        self._script_sha = None
        self._lua_script = None

    async def _get_redis(self):
        if not self.redis:
            self.redis = await get_redis()
        return self.redis

    def _load_script_content(self):
        if not self._lua_script:
            with open(SCRIPT_PATH, "r") as f:
                self._lua_script = f.read()
        return self._lua_script

    async def _get_script_sha(self, redis):
        if not self._script_sha:
            script_content = self._load_script_content()
            self._script_sha = await redis.script_load(script_content)
        return self._script_sha

    async def evaluate_risk(
        self, 
        user_id: str, 
        ip_address: str, 
        event_type: str,
        device_id: str = "unknown",
        country: str = ""
    ) -> dict:
        redis = await self._get_redis()
        sha = await self._get_script_sha(redis)
        current_time = int(time.time())
        
        # Keys mapping (aligns with Lua script comments)
        # 1: block:user:{user_id}
        # 2: block:ip:{ip}
        # 3: global:ip:{ip}
        # 4: risk:score:{user_id}
        # 5: history:devices:{user_id}
        # 6: history:ips:{user_id}
        # 7: state:geo:{user_id}
        # 8: events:{user_id} (Base event key)
        
        keys = [
            f"block:user:{user_id}",
            f"block:ip:{ip_address}",
            f"global:ip:{ip_address}",
            f"risk:score:{user_id}",
            f"history:devices:{user_id}",
            f"history:ips:{user_id}",
            f"state:geo:{user_id}",
            f"events:{user_id}"
        ]
        
        # Args
        # 1: user_id
        # 2: ip
        # 3: device_id
        # 4: event_type
        # 5: timestamp
        # 6: country
        
        args = [
            user_id,
            ip_address,
            device_id,
            event_type,
            current_time,
            country
        ]
        
        try:
            # Execute Lua Script
            # evalsha(sha, num_keys, *keys, *args)
            result_json = await redis.evalsha(sha, len(keys), *keys, *args)
            
            # Redis Lua cjson.encode returns a string
            if isinstance(result_json, str):
                result = json.loads(result_json)
            else:
                result = result_json # Should verify what redis-py returns for cjson encoded string
                
            return result
        except Exception as e:
            print(f"Risk Engine Error: {e}")
            # Fail Open
            return {
                "decision": "ALLOW",
                "risk_score": 0.0,
                "reason": "engine_error",
                "signals": [],
                "explanation": "Fail open due to internal error"
            }
