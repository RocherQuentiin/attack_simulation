"""
Module Injections Web (Membre 3) : SQLi + XSS reflechi (+ SSTI bonus, + CSP).

Ce fichier etait un seul module de 346 lignes ; il est decoupe en package
pour rester sous ~300 lignes par fichier, SANS rien changer a l'exterieur :
`ui/campaign.py` fait `importlib.import_module("modules.injection_attacker")`
puis cherche un attribut `run` sur ce qui est importe. Un package Python
s'importe exactement comme un module, et ce __init__.py expose `run` et
`InjectionAttacker` : rien d'autre a changer chez les coequipiers.

Repartition :
  constants.py  - payloads, signatures, marqueur XSS
  discovery.py  - extraction des points d'injection depuis le crawler
                  (+ filtre de perimetre : ignore les URLs hors du domaine cible)
  attacks.py    - les attaques elles-memes (SQLi, XSS, SSTI, CSP)
  core.py       - classe InjectionAttacker (etat, logs, envoi, orchestration)
"""

from typing import Callable, Optional
import threading

from modules.injection_attacker.core import InjectionAttacker

__all__ = ["InjectionAttacker", "run"]


# ==========================================================
# POINT D'ENTREE APPELE PAR ui/campaign.py
# ==========================================================
def run(
        target: str,
        discovery: Optional[dict] = None,
        stop_event: Optional[threading.Event] = None,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float], None]] = None,
        **_ignored,
) -> list[dict]:
    with InjectionAttacker(
            target=target,
            discovery=discovery,
            stop_event=stop_event,
            log_callback=log_callback,
            progress_callback=progress_callback,
    ) as attacker:
        return attacker.run_all()
