import tkinter as tk

class AuthAttacker(tk.Tk):
    def __init__(self, target: str, username: str, password: str):
        super().__init__()
        self.target = target
        self.username = username
        self.password = password

    def run(self):
        print(f"Running authentication attack on {self.target} with username '{self.username}' and password '{self.password}'")