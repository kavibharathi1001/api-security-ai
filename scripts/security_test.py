import requests
import time
import sys

BASE_URL = "http://127.0.0.1:8000"

def run_tests():
    print("===================================================================")
    print("   AI API SECURITY PLATFORM - LOCAL DEFENSIVE TEST SIMULATOR")
    print("===================================================================")
    
    # 1. Normal Traffic Test
    print("\n[1/7] Testing Normal User Request...")
    try:
        res = requests.get(f"{BASE_URL}/data", headers={"x-api-key": "user1-key", "User-Agent": "Mozilla/5.0"})
        print(f"Status Code: {res.status_code} (Expected: 200)")
        print(f"Response: {res.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 2. SQL Injection Attack Simulation
    print("\n[2/7] Testing SQL Injection Attack Payload...")
    try:
        res = requests.get(f"{BASE_URL}/data?query=1' OR '1'='1' --", headers={"User-Agent": "Mozilla/5.0"})
        print(f"Status Code: {res.status_code} (Expected: 403)")
        print(f"Response: {res.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 3. XSS Payload Simulation
    print("\n[3/7] Testing XSS Attack Payload...")
    try:
        res = requests.get(f"{BASE_URL}/data?search=<script>alert('xss')</script>", headers={"User-Agent": "Mozilla/5.0"})
        print(f"Status Code: {res.status_code} (Expected: 403)")
        print(f"Response: {res.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 4. Path Traversal Simulation
    print("\n[4/7] Testing Path Traversal Payload...")
    try:
        res = requests.get(f"{BASE_URL}/data?file=../../../../etc/passwd", headers={"User-Agent": "Mozilla/5.0"})
        print(f"Status Code: {res.status_code} (Expected: 403)")
        print(f"Response: {res.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 5. Command Injection Simulation
    print("\n[5/7] Testing Command Injection Payload...")
    try:
        res = requests.get(f"{BASE_URL}/data?cmd=cat /etc/passwd; id", headers={"User-Agent": "Mozilla/5.0"})
        print(f"Status Code: {res.status_code} (Expected: 403)")
        print(f"Response: {res.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 6. Brute Force Simulation
    print("\n[6/7] Simulating Brute Force Authentication Attempts...")
    for i in range(6):
        res = requests.post(f"{BASE_URL}/login", data={"username": "admin", "password": f"wrong_{i}"})
        print(f"  Attempt {i+1}: Status {res.status_code} -> {res.json()}")
        time.sleep(0.1)

    # 7. Rate Abuse Simulation
    print("\n[7/7] Simulating Rate Abuse / High Frequency Request Burst...")
    blocked = 0
    for i in range(25):
        res = requests.get(f"{BASE_URL}/test", headers={"User-Agent": "TestClient/1.0"})
        if res.status_code == 403:
            blocked += 1
        time.sleep(0.02)
    print(f"  Sent 25 rapid requests -> Blocked count: {blocked}")

    print("\n===================================================================")
    print("   TEST SUITE COMPLETE - Check Dashboard at http://localhost:8501")
    print("===================================================================")

if __name__ == "__main__":
    run_tests()
