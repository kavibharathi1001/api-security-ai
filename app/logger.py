from collections import defaultdict
import time

class RequestLogger:
    def __init__(self):
        self.logs = defaultdict(list)
        self.failed_logins = defaultdict(int)

    def log(self, client_id):
        now = time.time()
        self.logs[client_id].append(now)
        self.logs[client_id] = [t for t in self.logs[client_id] if now - t < 60]
        return self.logs[client_id]

    def log_failed_login(self, client_id):
        self.failed_logins[client_id] += 1

    def get_failed_logins(self, client_id):
        return self.failed_logins[client_id]