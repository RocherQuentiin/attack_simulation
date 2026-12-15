import difflib
import threading
from typing import Callable, Optional

import requests

from .attacks import test_sqli, test_ssti, test_xss
from .discovery import extract_injection_points


class InjectionAttacker:
    def __init__(
            self,
            target: str,
            discovery: Optional[dict] = None,
            stop_event: Optional[threading.Event] = None,
            log_callback: Optional[Callable[[str], None]] = None,
            progress_callback: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.base_url = target.rstrip("/")
        self.discovery = discovery or {"pages": [], "forms": [], "url_params": [], "cookies": []}
        self.stop_event = stop_event
        self.log_callback = log_callback
        self.progress_callback = progress_callback
        self.results: list[dict] = []
        self.session = requests.Session()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.session.close()

    def _log(self, msg: str) -> None:
        if self.log_callback:
            self.log_callback(f"[Membre 3 - Injections] {msg}")
        else:
            print(f"[Membre 3 - Injections] {msg}")

    def _progress(self, val: float) -> None:
        if self.progress_callback:
            self.progress_callback(val)

    def _stopped(self) -> bool:
        return self.stop_event is not None and self.stop_event.is_set()

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        if not a and not b:
            return 1.0
        return difflib.SequenceMatcher(None, a, b).ratio()

    def _record(
            self,
            attack_name: str,
            owasp_category: str,
            target: str,
            status: str,
            severity: str,
            payload: str,
            proof: str,
            remediation: str,
    ) -> None:
        entry = {
            "author": "Membre 3",
            "attack_name": attack_name,
            "owasp_category": owasp_category,
            "target": target,
            "status": status,
            "severity": severity,
            "payload": payload,
            "proof": proof,
            "remediation": remediation,
        }
        sig = (attack_name, target, status, payload)
        existing = {(r["attack_name"], r["target"], r["status"], r["payload"]) for r in self.results}
        if sig not in existing:
            self.results.append(entry)
            if status == "VULNERABLE":
                self._log(f"[!] FAILLE ({severity}) : {attack_name} sur {target}")

    def _send(self, point: dict, payload: str):
        data = dict(point["extra_data"])
        data[point["param"]] = payload
        if point["method"] == "POST":
            return self.session.post(point["url"], data=data, timeout=5, allow_redirects=False)
        return self.session.get(point["url"], params=data, timeout=5, allow_redirects=False)

    def run_all(self) -> list[dict]:
        self._progress(5)
        points = extract_injection_points(self.base_url, self.discovery)
        self._log(f"{len(points)} point(s) d'injection a analyser.")

        for idx, point in enumerate(points):
            if self._stopped():
                self._log("Scan interrompu par l'utilisateur.")
                break

            self._log(f"Analyse {point['method']} {point['url']} (parametre '{point['param']}')")
            test_sqli(self, point)
            test_xss(self, point)
            test_ssti(self, point)

            self._progress(10 + ((idx + 1) / len(points)) * 80)

        # Sépare les détections brutes en 2 catégories pour respecter le contrat exact (2 résultats)
        sqli_hits = [r for r in self.results if "SQL Injection" in r["attack_name"]]
        xss_hits = [r for r in self.results if "XSS" in r["attack_name"] or "Template" in r["attack_name"]]

        # 1. Résultat consolidé SQL Injection
        if sqli_hits:
            sqli_result = {
                "author": "Membre 3",
                "attack_name": "SQL Injection (Error & Boolean-based)",
                "owasp_category": "A03:2021 - Injection",
                "target": sqli_hits[0]["target"],
                "status": "VULNERABLE",
                "severity": "HIGH",
                "payload": " | ".join(dict.fromkeys(h["payload"] for h in sqli_hits)),
                "proof": " ; ".join(
                    dict.fromkeys(f"{h['attack_name']}: {h['proof']}" for h in sqli_hits)
                ),
                "remediation": "Utiliser des requetes preparees (parametrees) et desactiver l'affichage des erreurs SQL.",
            }
        else:
            sqli_result = {
                "author": "Membre 3",
                "attack_name": "SQL Injection (Error & Boolean-based)",
                "owasp_category": "A03:2021 - Injection",
                "target": self.base_url,
                "status": "FAILED" if self._stopped() else "PROTECTED",
                "severity": "LOW",
                "payload": "' OR '1'='1",
                "proof": "Scan interrompu." if self._stopped() else "Aucune erreur SGBD ni alteration booleenne observee.",
                "remediation": "Maintenir l'usage des requetes parametrees.",
            }

        # 2. Résultat consolidé XSS Réfléchi (+ CSP / SSTI)
        if xss_hits:
            xss_result = {
                "author": "Membre 3",
                "attack_name": "Reflected Cross-Site Scripting (XSS)",
                "owasp_category": "A03:2021 - Injection",
                "target": xss_hits[0]["target"],
                "status": "VULNERABLE",
                "severity": "HIGH" if any(h["severity"] == "HIGH" for h in xss_hits) else "MEDIUM",
                "payload": " | ".join(dict.fromkeys(h["payload"] for h in xss_hits)),
                "proof": " ; ".join(
                    dict.fromkeys(f"{h['attack_name']}: {h['proof']}" for h in xss_hits)
                ),
                "remediation": "Echapper toutes les sorties utilisateur (html.escape) et appliquer une Content-Security-Policy.",
            }
        else:
            xss_result = {
                "author": "Membre 3",
                "attack_name": "Reflected Cross-Site Scripting (XSS)",
                "owasp_category": "A03:2021 - Injection",
                "target": self.base_url,
                "status": "FAILED" if self._stopped() else "PROTECTED",
                "severity": "LOW",
                "payload": "\"><img src=x onerror=alert(1)>",
                "proof": "Scan interrompu." if self._stopped() else "Les caracteres speciaux HTML sont correctement filtres ou encodes.",
                "remediation": "Maintenir l'encodage contextuel et la CSP.",
            }

        self._progress(100)
        return [sqli_result, xss_result]