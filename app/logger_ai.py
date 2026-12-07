import csv
import os

FILE = "traffic.csv"

def init_file():
    if not os.path.exists(FILE):
        with open(FILE, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["request_count", "response_time", "label"])


def log_data(request_count, response_time, label):
    with open("logs.csv", "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([request_count, response_time, str(label)])