from fastapi.testclient import TestClient
from src.main import app
import time

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_fraud_flow():
    # Clear Redis (optional, or use distinct user_id)
    user_id = f"test_user_{int(time.time())}"
    ip = "10.0.0.1"
    device = "device_A"

    # 1. First event: New Device + New IP
    # Expected: 20 (New Device) + 15 (New IP) = 35.0
    payload = {
        "user_id": user_id,
        "ip_address": ip,
        "event_type": "login_success",
        "device_id": device,
        "country": "US"
    }
    print("\n--- Step 1: Initial Login ---")
    response = client.post("/v1/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    print(f"Risk: {data}")
    # Note: Previous score was 0.
    # Score = 35
    assert data["risk_score"] == 35.0
    assert data["decision"] == "ALLOW"

    # 2. Second event: Same Device, Same IP, Low Velocity
    # Expected: 35 * 0.9 = 31.5. No new signals.
    payload["event_type"] = "login_success"
    print("\n--- Step 2: Subsequent Login ---")
    response = client.post("/v1/analyze", json=payload)
    data = response.json()
    print(f"Risk: {data}")
    assert abs(data["risk_score"] - 31.5) < 0.1
    assert data["decision"] == "ALLOW"

    # 3. Third event: Velocity Attack (Login Failed)
    # We need > 5 login_failed in 60s to trigger +40
    print("\n--- Step 3: Velocity Attack (6 attempts) ---")
    
    payload["event_type"] = "login_failed"
    final_data = {}
    
    # 5 attempts (count=5, safe)
    for i in range(5):
        client.post("/v1/analyze", json=payload)
    
    # 6th attempt (count=6, trigger velocity_high)
    response = client.post("/v1/analyze", json=payload)
    final_data = response.json()
    print(f"Final Attempt Risk: {final_data}")
    
    # Check trigger
    signal_types = [s["type"] for s in final_data["signals"]]
    assert "velocity_high" in signal_types
    assert final_data["decision"] in ["CHALLENGE", "BLOCK"]
    
    # 4. Trigger Block (Geo Hopping)
    # Change Country to "CN" (Impossible travel) -> +60
    # Also New IP -> +15
    print("\n--- Step 4: Geo Hopping ---")
    payload["country"] = "CN"
    payload["ip_address"] = "1.2.3.4" 
    
    response = client.post("/v1/analyze", json=payload)
    data = response.json()
    print(f"Geo Hop Risk: {data}")
    
    signal_types = [s["type"] for s in data["signals"]]
    assert "geo_impossible_travel" in signal_types
    assert "new_ip" in signal_types
    assert data["decision"] == "BLOCK"

if __name__ == "__main__":
    try:
        test_health()
        print("Health Check: PASS")
        test_fraud_flow()
        print("Fraud Flow: PASS")
    except Exception as e:
        print(f"Tests Failed: {e}")
        exit(1)
