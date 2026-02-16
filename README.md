🔐 Realtime Fraud Risk Engine

A production-grade, low-latency fraud prevention microservice designed to protect high-traffic telecom APIs (login, OTP validation, notification flows) using dynamic behavioral risk scoring and real-time rule evaluation.

📌 Overview

This service operates as an inline fraud prevention layer that evaluates API activity in real-time and returns one of three decisions:

✅ ALLOW

⚠️ CHALLENGE

❌ BLOCK

The engine is optimized for:

10,000+ requests per minute

<100ms decision latency

Stateless horizontal scalability

Redis-backed hot state storage

It is built to simulate fraud prevention systems used in telecom-scale platforms such as:

Jio Platforms

Twilio

🎯 Problem Statement

High-traffic telecom and customer engagement APIs are vulnerable to:

OTP brute force attacks

Credential stuffing

High-velocity failed login attempts

API abuse / traffic spikes

Suspicious multi-IP login behavior

Traditional logging systems detect fraud after damage occurs.

This engine prevents fraud in real-time within the request path.

🏗 High-Level Architecture
Client Request
      ↓
FastAPI Fraud Service
      ↓
Redis (Hot State Store)
      ↓
Risk Decision Engine
      ↓
ALLOW / CHALLENGE / BLOCK


Optional extensions:

Async audit logging

Background analytics workers

Dashboard layer

⚙️ Core Design Principles
1️⃣ Inline Prevention (Not Post-Event Detection)

Fraud is evaluated synchronously before request completion.

2️⃣ Redis-First Hot Path

All real-time state (risk score, rate windows, blocklists) stored in Redis.

3️⃣ Sliding Window Rate Limiting

Uses Redis ZSET for precise rolling-window detection.

4️⃣ Dynamic Risk Scoring with Decay

Risk increases with suspicious events and decays over time.

5️⃣ Fail-Open Resilience

If Redis is unavailable, traffic defaults to ALLOW to prevent system-wide denial of service.

🧠 Risk Scoring Model

Each suspicious signal contributes weighted risk points.

Example:

Signal	Risk Points
New Device	+20
New IP	+15
Failed Login	+20
Banned Geo	+50
Thresholds
Risk Score	Action
0–30	ALLOW
30–70	CHALLENGE
70+	BLOCK
Exponential Decay

Risk score decays over time using:

NewScore = CurrentScore × e^(-λΔt)


This prevents permanent penalization of users.

📦 Tech Stack

Python (FastAPI)

Redis (Async)

Docker & Docker Compose

Async I/O (asyncio)

Redis Pipelining / Atomic operations

🚀 Running the Project
Prerequisites

Docker Desktop installed

Start Services
docker compose up --build


Services Started:

Fraud Engine → http://localhost:8000

Redis → Port 6379

Health Check
curl http://localhost:8000/health


Expected:

{
  "status": "ok",
  "redis": "ok"
}

🧪 Example API Usage
Analyze Event
curl -X POST http://localhost:8000/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "user_123",
    "ip_address": "10.0.0.1",
    "event_type": "login_failed"
  }'

Example Response
{
  "decision": "BLOCK",
  "risk_score": 75.0,
  "reason": "risk_threshold"
}

🧪 Running Integration Tests

Inside Docker:

docker compose exec fraud-engine python -m tests.test_integration

🔍 Internal Flow (Request Lifecycle)

Validate input payload (Pydantic)

Check active block in Redis

Fetch current risk score

Apply decay calculation

Execute rule-based evaluation

Update sliding windows

Update risk score

Compare against thresholds

Return decision

Async log event

📊 Performance Considerations

Redis pipelining reduces network overhead

No database calls in hot path

Stateless API layer enables horizontal scaling

ZSET ensures precise rolling window detection

TTL-based block keys prevent permanent lockouts

⚖ Design Trade-offs
Decision	Trade-off
Redis over DB	Higher memory cost, lower latency
Sliding Window vs Fixed Window	Higher memory usage, better precision
Fail-Open	Possible fraud during outage, prevents system-wide denial
🔒 Security Considerations

Rate-limited endpoints

TTL-based blocklists

Structured JSON logging

Ready for RBAC dashboard extension

Supports manual override mechanism

📈 Scalability Strategy

FastAPI is stateless → scale via multiple workers

Redis cluster-ready (hash slot tagging supported)

Horizontal scaling compatible with Kubernetes

Async background tasks extensible to Kafka/Celery

🧭 Future Enhancements

ML-based anomaly detection layer

Adaptive risk thresholds

Kafka event streaming

Fraud analytics dashboard

Multi-region Redis cluster support

Device fingerprinting integration

🎓 Learning Objectives

This project demonstrates:

Distributed system design

Real-time state management

Risk scoring architecture

Async Python patterns

Containerized microservice deployment

Performance-aware backend engineering

📄 License

For educational and demonstration purposes.

🏁 Author

Built as a production-style backend engineering demonstration project.

🔥 This README Signals

Infrastructure thinking

Scalability awareness

Performance mindset

Security engineering depth

Not a CRUD app.
