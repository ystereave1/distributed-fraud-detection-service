-- KEYS:
-- 1: block:user:{user_id}
-- 2: block:ip:{ip}
-- 3: global:ip:{ip}
-- 4: risk:score:{user_id}
-- 5: history:devices:{user_id}
-- 6: history:ips:{user_id}
-- 7: state:geo:{user_id}
-- 8: events:{user_id}:{event_type} (Dynamic, constructed in script or passed? Better to pass base key)
--    Actually, for velocity we need specific event keys. Let's construct them in Lua or pass them.
--    To keep it simple and atomic, we will generate sub-keys or pass them.
--    Standard practice: Pass all KEYS that are accessed.
--    However, variable number of keys is hard.
--    Let's assume we pass base keys and valid args.
--    
--    Wait, strict Redis Cluster requires all keys to map to same slot.
--    User_id based keys map to same slot if using hash tags {user_id}.
--    global:ip:{ip} might NOT be on same slot as {user_id}.
--    PROMPT CONSTRAINT: "Redis as a state store... Horizontal scalability".
--    If we use a single Redis instance or non-sharded, it's fine.
--    If sharded, global IP check might need to be separate or we accept cross-slot error (which fails in Lua).
--    
--    Workaround: checks global:ip separately in Python? No, user wants EVERYTHING in Lua.
--    "Single Lua script execution per request".
--    Assumption: We are using a single high-performance Redis instance or we accept {user_id} sharding and ignore global IP atomicity relative to user, 
--    OR we put everything on one node.
--    
--    Let's write the script assuming standard Redis (non-cluster) or compatible proxy.

local user_id = ARGV[1]
local ip_address = ARGV[2]
local device_id = ARGV[3]
local event_type = ARGV[4]
local timestamp = tonumber(ARGV[5]) or 0
local country = ARGV[6]

-- KEYS are passed for strictness, but we can also construct them if we trust the setup.
-- To allow keys to be passed explicitly for Cluster compatibility (if using hash tags), we should try to use KEYS table.
-- But for simplicity and readability in this prompt answer, we will construct keys using the {tag} convention if needed, 
-- but here we'll assume standalone or properly tagged keys.

local k_block_user = KEYS[1]
local k_block_ip = KEYS[2]
local k_global_ip = KEYS[3]
local k_risk_score = KEYS[4]
local k_hist_dev = KEYS[5]
local k_hist_ip = KEYS[6]
local k_state_geo = KEYS[7]
local k_event_base = KEYS[8] -- events:{user_id}

-- Rule Thresholds / Scores
local SCORE_VELOCITY_LOGIN = 40
local SCORE_DEVICE_NEW = 20
local SCORE_DEVICE_MANY = 50
local SCORE_IP_NEW = 15
local SCORE_IP_GEO_CHANGE = 60
local SCORE_OTP_ABUSE = 30

local THRESHOLD_BLOCK = 70
local THRESHOLD_CHALLENGE = 40

local signals = {}
local total_signal_score = 0

-- Helper to add signal
local function add_signal(type, score)
    table.insert(signals, {type=type, score=score})
    total_signal_score = total_signal_score + score
end

-- 1. Blocklist Pre-check
if redis.call("EXISTS", k_block_user) == 1 then
    return cjson.encode({decision="BLOCK", risk_score=100, signals={{type="blocklist_user", score=100}}, explanation="User is blocked"})
end
if redis.call("EXISTS", k_block_ip) == 1 then
    return cjson.encode({decision="BLOCK", risk_score=100, signals={{type="blocklist_ip", score=100}}, explanation="IP is blocked"})
end

-- 2. Global IP Rate Rule
-- > 100 login attempts / min -> Block IP 15m
redis.call("ZADD", k_global_ip, timestamp, timestamp .. ":" .. user_id) -- distinct member
redis.call("ZREMRANGEBYSCORE", k_global_ip, 0, timestamp - 60)
local ip_rate = redis.call("ZCARD", k_global_ip)
if ip_rate > 100 then
    redis.call("SETEX", k_block_ip, 900, "rate_limit_exceeded")
    return cjson.encode({decision="BLOCK", risk_score=100, signals={{type="global_ip_rate", score=100}}, explanation="Global IP rate limit exceeded"})
end

-- 3. Record Current Event
local k_event_curr = k_event_base .. ":" .. event_type
redis.call("ZADD", k_event_curr, timestamp, timestamp .. ":" .. ip_address)
redis.call("ZREMRANGEBYSCORE", k_event_curr, 0, timestamp - 86400) -- Keep 24h history for extensive rules if needed

-- 4. Compute Signals

-- A. Velocity Rule (Login Failed)
if event_type == "login_failed" then
    local k_login_fail = k_event_base .. ":login_failed"
    local count_1m = redis.call("ZCOUNT", k_login_fail, timestamp - 60, timestamp)
    local count_5m = redis.call("ZCOUNT", k_login_fail, timestamp - 300, timestamp)
    
    if count_5m > 10 then
        -- Immediate Block
        redis.call("SETEX", k_block_user, 900, "velocity_abuse")
        add_signal("velocity_max_abuse", 100)
    elseif count_1m > 5 then
        add_signal("velocity_high", SCORE_VELOCITY_LOGIN)
    end
end

-- B. OTP Abuse Rule
if event_type == "otp_request" then
    local k_otp = k_event_base .. ":otp_request"
    local count_2m = redis.call("ZCOUNT", k_otp, timestamp - 120, timestamp)
    if count_2m > 3 then
        add_signal("otp_abuse", SCORE_OTP_ABUSE)
    end
end

-- C. Device Rule
-- history:devices:{user_id} -> ZSET
local device_score = redis.call("ZSCORE", k_hist_dev, device_id)
if not device_score then
    add_signal("new_device", SCORE_DEVICE_NEW)
    redis.call("ZADD", k_hist_dev, timestamp, device_id)
else
    redis.call("ZADD", k_hist_dev, timestamp, device_id) -- update seen time
end
-- Check distinct devices in 24h
redis.call("ZREMRANGEBYSCORE", k_hist_dev, 0, timestamp - 86400)
local distinct_devices = redis.call("ZCARD", k_hist_dev)
if distinct_devices > 5 then
    add_signal("many_devices", SCORE_DEVICE_MANY)
end

-- D. IP Rule & Geo Hopping
local ip_score = redis.call("ZSCORE", k_hist_ip, ip_address)
if not ip_score then
    add_signal("new_ip", SCORE_IP_NEW)
    redis.call("ZADD", k_hist_ip, timestamp, ip_address)
end
redis.call("ZREMRANGEBYSCORE", k_hist_ip, 0, timestamp - 86400)

-- Geo Hopping
if country and country ~= "" then
    local last_country = redis.call("HGET", k_state_geo, "country")
    local last_geo_ts = tonumber(redis.call("HGET", k_state_geo, "timestamp")) or 0
    
    if last_country and last_country ~= country then
        if (timestamp - last_geo_ts) < 300 then -- 5 minutes
            add_signal("geo_impossible_travel", SCORE_IP_GEO_CHANGE)
        end
    end
    -- Update Geo State
    redis.call("HSET", k_state_geo, "country", country, "timestamp", timestamp)
end

-- 5. Risk Decay & Update
local prev_risk = tonumber(redis.call("GET", k_risk_score)) or 0
local new_risk = (prev_risk * 0.9) + total_signal_score

-- Update Score
redis.call("SETEX", k_risk_score, 86400, new_risk)

-- 6. Decision
local decision = "ALLOW"
local explanation = "Low risk"

if new_risk >= THRESHOLD_BLOCK then
    decision = "BLOCK"
    explanation = "Risk score too high (" .. new_risk .. ")"
    redis.call("SETEX", k_block_user, 900, "high_risk_score")
elseif new_risk >= THRESHOLD_CHALLENGE then
    decision = "CHALLENGE"
    explanation = "Suspicious activity detected"
end

-- Override if specific critical signals present
for _, s in ipairs(signals) do
    if s.type == "velocity_max_abuse" then 
        decision = "BLOCK" 
        explanation = "Velocity Abuse"
    end
end

return cjson.encode({
    decision = decision,
    risk_score = new_risk,
    signals = signals,
    explanation = explanation
})
