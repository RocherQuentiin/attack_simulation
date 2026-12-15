
AUTHOR = "Membre 2"

def __init__(self, target: str, username: str, password: str):
    self.target = target
    self.username = username
    self.password = password

def run(target, discovery, stop_event=None, log_callback=None, progress_callback=None):
    print(f"Running authentication attack on {target}")
    log = log_callback or (lambda m: None)
    progress = progress_callback or (lambda v: None)

    credentialsStuffingAndDictionaryAttack(target, discovery, log, stop_event)

def credentialsStuffingAndDictionaryAttack(target, discovery, log, stop_event):
    name = "Credential Stuffing & Dictionary Attack Automatisé sur Formulaires Détectés"
    owasp = "Credential Stuffing & Dictionary Attack"
    target = target.rstrip("/") + "/login"

    
