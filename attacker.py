import requests

url = "http://127.0.0.1:8000/data"

for i in range(200):
    res = requests.get(url)
    print(i, res.json())