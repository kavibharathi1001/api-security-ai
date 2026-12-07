import requests

url = "http://127.0.0.1:8000/login"

for i in range(20):
    res = requests.post(url, data={
        "username": "admin",
        "password": "wrong"
    })
    print(i, res.json())