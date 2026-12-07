import requests
import random
import time

URL = "http://127.0.0.1:8000/test"

user_agents = [
    "Mozilla/5.0",
    "Chrome/120.0",
    "Safari/537.36",
    "bot",
    "curl/7.68.0"
]

while True:
    try:
        headers = {
            "User-Agent": random.choice(user_agents)
        }

        requests.get(URL, headers=headers)

        # simulate normal vs attack traffic
        # simulate DDoS sometimes
        if random.random() < 0.2:
            delay = 0.01   # very fast → attack
        else:
            delay = random.uniform(0.5, 2)
        time.sleep(delay)

    except Exception as e:
        print("Error:", e)