

class AuthAttacker():
    def __init__(self, target: str, username: str, password: str):
        self.target = target
        self.username = username
        self.password = password

    def run(self):
        print(f"Running authentication attack on {self.target} with username '{self.username}' and password '{self.password}'")