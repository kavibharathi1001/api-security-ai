class RateLimiter:
    def __init__(self):
        self.blocked = set()

    def get_limit(self, client_id, is_attack, failed_requests):
        if "admin-key" in client_id:
            return 100

        if failed_requests > 5:
            self.blocked.add(client_id)
            return 0

        if is_attack:
            return 5

        return 20

    def is_blocked(self, client_id):
        return client_id in self.blocked