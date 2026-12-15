import difflib
import re
import threading
from typing import Callable, Optional
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse
import requests


class OWASPScanner:
    # Signatures d'erreur SGBD : regex précises plutôt que des sous-chaînes
    # vagues (ex: "ora-" ou "syntax error" seuls), pour réduire les faux positifs.
    SQL_ERROR_PATTERNS = [
        re.compile(r"sqlite3\.operationalerror", re.I),
        re.compile(r"unrecognized token", re.I),
        re.compile(r"near \".*\": syntax error", re.I),
        re.compile(r"you have an error in your sql syntax", re.I),
        re.compile(r"warning: mysqli?_fetch", re.I),
        re.compile(r"ora-\d{5}", re.I),
        re.compile(r"unterminated quoted string", re.I),  # PostgreSQL / pg_query
        re.compile(r"microsoft ole db provider for odbc drivers", re.I),
        re.compile(r"unclosed quotation mark after the character string", re.I),
    ]

    # Marqueur unique par scan pour la détection XSS : on ne confond jamais
    # un ancien contenu de page avec le payload qu'on vient d'envoyer.
    XSS_MARKER = "xsScAn7f3q"

    def __init__(
            self,
            target_url: str,
            base_target: Optional[str] = None,
            log_callback: Optional[Callable[[str], None]] = None,
            progress_callback: Optional[Callable[[float], None]] = None,
            finding_callback: Optional[Callable[[dict], None]] = None,
            stop_event: Optional[threading.Event] = None,
    ) -> None:
        self.raw_url = target_url.strip()
        parsed = urlparse(self.raw_url)

        if base_target:
            base_clean = base_target.strip()
            if not base_clean.startswith(("http://", "https://")):
                base_clean = "http://" + base_clean
            # On ne garde que scheme+netloc : un base_target qui contient déjà
            # un chemin (ex: "http://host/app") ne doit pas être concaténé
            # deux fois avec custom_path (bug corrigé : /app/app/search).
            base_parsed = urlparse(base_clean)
            self.base_url = f"{base_parsed.scheme}://{base_parsed.netloc}"
        elif parsed.scheme:
            self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        else:
            self.base_url = self.raw_url.rstrip("/")

        self.custom_path = parsed.path if parsed.path and parsed.path != "/" else None
        self.custom_params = parse_qs(parsed.query)

        self.log_callback = log_callback
        self.progress_callback = progress_callback
        self.finding_callback = finding_callback
        self.stop_event = stop_event
        self.results: list[dict] = []
        self.session = requests.Session()
        # On gère nous-mêmes les redirections (voir scan_access_control) :
        # suivre automatiquement une redirection vers /login transformerait
        # une page protégée en faux positif "route sensible accessible".
        self.session.max_redirects = 5

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.session.close()

    def _log(self, message: str) -> None:
        if self.log_callback:
            self.log_callback(f"[OWASP] {message}")
        else:
            print(f"[OWASP] {message}")

    def _update_progress(self, value: float) -> None:
        if self.progress_callback:
            self.progress_callback(value)

    def _is_stopped(self) -> bool:
        return self.stop_event is not None and self.stop_event.is_set()

    def _add_finding(
            self, module: str, vulnerability: str, target: str, severity: str, detail: str
    ) -> None:
        finding = {
            "module": module,
            "vulnerability": vulnerability,
            "target": target,
            "severity": severity,
            "detail": detail,
        }
        if finding not in self.results:
            self.results.append(finding)
            self._log(f"[!] FAILLE ({severity}) : {vulnerability} sur {target}")
            # Permet à l'UI d'afficher chaque faille dès qu'elle est trouvée,
            # au lieu d'attendre la fin du module (voir run_all).
            if self.finding_callback:
                self.finding_callback(finding)

    def _inject_param_in_url(self, url: str, param_name: str, payload: str) -> str:
        parsed = urlparse(url)
        query_params = parse_qs(parsed.query)
        query_params[param_name] = [payload]
        new_query = urlencode(query_params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _send_payload(self, url: str, param_name: str, payload: str, method: str = "GET"):
        if method.upper() == "POST":
            return self.session.post(
                url, data={param_name: payload}, timeout=5, allow_redirects=False
            )
        test_url = self._inject_param_in_url(url, param_name, payload)
        return self.session.get(test_url, timeout=5, allow_redirects=False)

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        """1.0 = identiques, 0.0 = totalement différentes."""
        if not a and not b:
            return 1.0
        return difflib.SequenceMatcher(None, a, b).ratio()

    # ==========================================================
    # 1. SQL INJECTION (Error-Based & Boolean-Based)
    # ==========================================================
    def scan_sqli(
            self, endpoint: str = "/search", param: str = "q", methods: tuple = ("GET", "POST")
    ) -> None:
        if self._is_stopped():
            return
        target_url = f"{self.base_url}{endpoint}"
        self._log(f"Test SQL Injection sur {target_url} (param '{param}')...")

        error_payloads = ["'", '"', "' OR '1'='1", "' UNION SELECT NULL--"]

        for method in methods:
            if self._is_stopped():
                return

            # --- Error-based ---
            for payload in error_payloads:
                if self._is_stopped():
                    return
                try:
                    res = self._send_payload(target_url, param, payload, method=method)
                    body_lower = res.text.lower()
                    for pattern in self.SQL_ERROR_PATTERNS:
                        match = pattern.search(body_lower)
                        if match:
                            self._add_finding(
                                module="OWASP-SQLi",
                                vulnerability=f"SQL Injection (Error-based - {method})",
                                target=target_url,
                                severity="HIGH",
                                detail=f"Payload: {payload} | Signature: '{match.group(0)}'",
                            )
                            break
                except requests.RequestException:
                    pass

            if self._is_stopped():
                return

            # --- Boolean-based ---
            # On compare TRUE et FALSE à une réponse de référence (requête
            # neutre) plutôt qu'entre elles seules : ça filtre le bruit
            # aléatoire (timestamp, compteur...) et détecte un payload mal
            # adapté au contexte (ex: LIKE '%...%' plutôt que = '...').
            try:
                baseline = self._send_payload(target_url, param, "zzNoMatch9f3", method=method)
                true_variants = ["' OR '1'='1'--", "' AND 1=1--", "%' OR '1'='1"]
                false_variants = ["' OR '1'='2'--", "' AND 1=2--", "%' OR '1'='2"]

                best_true, best_false = None, None
                for t_payload, f_payload in zip(true_variants, false_variants):
                    if self._is_stopped():
                        return
                    res_true = self._send_payload(target_url, param, t_payload, method=method)
                    res_false = self._send_payload(target_url, param, f_payload, method=method)
                    if res_true.status_code != 200 or res_false.status_code != 200:
                        continue

                    sim_true_base = self._similarity(res_true.text, baseline.text)
                    sim_false_base = self._similarity(res_false.text, baseline.text)
                    sim_true_false = self._similarity(res_true.text, res_false.text)

                    # TRUE doit différer de FALSE, et au moins une des deux
                    # doit différer de la baseline (sinon le paramètre n'a
                    # simplement aucun effet observable).
                    if sim_true_false < 0.97 and min(sim_true_base, sim_false_base) < 0.97:
                        best_true, best_false = t_payload, f_payload
                        break

                if best_true:
                    self._add_finding(
                        module="OWASP-SQLi",
                        vulnerability=f"SQL Injection (Boolean-based - {method})",
                        target=target_url,
                        severity="HIGH",
                        detail=(
                            f"Reponses distinctes entre '{best_true}' (vrai) et '{best_false}' (faux)",
                            f"'{best_false}' (faux), confirme sur 2 paires de payloads"
                        ),
                    )
            except requests.RequestException:
                pass

    # ==========================================================
    # 2. XSS RÉFLÉCHI (GET & POST)
    # ==========================================================
    def scan_xss(
            self, endpoint: str = "/search", param: str = "q", methods: tuple = ("GET", "POST")
    ) -> None:
        if self._is_stopped():
            return
        target_url = f"{self.base_url}{endpoint}"
        self._log(f"Test XSS Reflechi sur {target_url} (param '{param}')...")

        for method in methods:
            if self._is_stopped():
                return
            try:
                # 1) Sonde neutre avec marqueur unique : on observe quels
                # caractères spéciaux survivent. Volontairement SANS
                # apostrophe : une apostrophe peut casser une requête SQL en
                # amont (contexte LIKE '%...%') et produire un 500 qui masque
                # la réflexion avant même qu'on ait pu l'observer - c'est
                # exactement ce qui faisait échouer le payload <script> sur
                # une cible déjà vulnérable au SQLi.
                probe = f"{self.XSS_MARKER}<>\""
                res = self._send_payload(target_url, param, probe, method=method)
                content_type = res.headers.get("Content-Type", "")
                if "html" not in content_type.lower():
                    continue  # pas de rendu HTML -> pas de risque XSS classique ici

                body = res.text
                if self.XSS_MARKER not in body:
                    continue  # rien n'est reflété du tout (ex: erreur 500 en amont)

                raw_reflected = probe in body
                if not raw_reflected:
                    continue  # reflété mais encodé (&lt;&gt;&quot;) -> pas vulnérable

                # 2) Confirmation avec un payload exécutable réel. Toujours
                # SANS apostrophe, pour la même raison qu'à l'étape 1 -
                # alert('...') aurait réintroduit exactement le problème
                # qu'on vient de contourner.
                exec_payload = "\"><img src=x onerror=alert(1)>"
                res2 = self._send_payload(target_url, param, exec_payload, method=method)
                if exec_payload in res2.text:
                    self._add_finding(
                        module="OWASP-XSS",
                        vulnerability=f"Reflected Cross-Site Scripting ({method})",
                        target=target_url,
                        severity="MEDIUM",
                        detail=f"Caracteres <, >, \" reflechis sans encodage. Payload: {exec_payload}",
                    )
            except requests.RequestException:
                pass

    # ==========================================================
    # 3. BROKEN ACCESS CONTROL (IDOR & Path Traversal)
    # ==========================================================
    def scan_access_control(
            self, idor_endpoint: str = "/profile", id_param: str = "id"
    ) -> None:
        if self._is_stopped():
            return
        target_url = f"{self.base_url}{idor_endpoint}"
        self._log(f"Test IDOR & Controle d'acces sur {target_url}...")

        test_ids = ["1", "2", "3", "0"]
        distinct_responses = {}
        not_found_markers = ["not found", "introuvable", "inexistant", "erreur", "unauthorized"]

        for test_id in test_ids:
            if self._is_stopped():
                return
            try:
                res = self._send_payload(target_url, id_param, test_id, method="GET")
                content = res.text.strip()
                if (
                        res.status_code == 200
                        and len(content) > 10
                        and not any(marker in content.lower() for marker in not_found_markers)
                ):
                    distinct_responses[test_id] = content
            except requests.RequestException:
                pass

        if len(set(distinct_responses.values())) >= 2:
            self._add_finding(
                module="OWASP-AccessControl",
                vulnerability="Insecure Direct Object Reference (IDOR)",
                target=target_url,
                severity="HIGH",
                detail=f"Acces non restreint aux IDs : {', '.join(distinct_responses.keys())}",
            )

        # Réponse de référence sur une route qui n'existe presque certainement
        # pas : si le serveur renvoie une "soft 404" en HTTP 200 (template
        # d'erreur custom), on peut la distinguer d'une vraie route sensible.
        try:
            probe = self.session.get(
                f"{self.base_url}/__owasp_probe_zzq9f3__", timeout=5, allow_redirects=False
            )
            soft_404_body = probe.text if probe.status_code == 200 else None
        except requests.RequestException:
            soft_404_body = None

        sensitive_paths = ["/admin", "/config"]
        for path in sensitive_paths:
            if self._is_stopped():
                return
            full_url = f"{self.base_url}{path}"
            try:
                res = self.session.get(full_url, timeout=5, allow_redirects=False)
                if res.status_code in (301, 302, 303, 307, 308):
                    continue  # redirige (souvent vers /login) -> pas accessible tel quel
                if res.status_code != 200:
                    continue
                if soft_404_body is not None and self._similarity(res.text, soft_404_body) > 0.9:
                    continue  # ressemble à la page d'erreur générique du site
                self._add_finding(
                    module="OWASP-AccessControl",
                    vulnerability="Unprotected Sensitive Endpoint",
                    target=full_url,
                    severity="MEDIUM",
                    detail=f"Route sensible accessible sans authentification (HTTP {res.status_code}) : {path}",
                )
            except requests.RequestException:
                pass

        # Path traversal : payload dans le endpoint fourni par l'utilisateur
        # (et non plus codé en dur sur /search), avec une variante encodée
        # pour contourner la normalisation faite par requests/urllib3 sur
        # les "../" littéraux dans le chemin.
        traversal_endpoint = idor_endpoint if idor_endpoint != "/profile" else "/search"
        traversal_param = "q" if traversal_endpoint == "/search" else id_param
        traversals = [
            ("../" * 6 + "etc/passwd", "root:"),
            (quote("../" * 6 + "etc/passwd", safe=""), "root:"),
            ("../" * 6 + "Windows/win.ini", "[extensions]"),
        ]
        for payload, signature in traversals:
            if self._is_stopped():
                return
            full_url = f"{self.base_url}{traversal_endpoint}"
            try:
                res = self._send_payload(full_url, traversal_param, payload, method="GET")
                body_lower = res.text.lower()
                if signature.lower() in body_lower:
                    self._add_finding(
                        module="OWASP-AccessControl",
                        vulnerability="Path Traversal / Local File Inclusion",
                        target=f"{full_url}?{traversal_param}={payload}",
                        severity="HIGH",
                        detail=f"Lecture de fichier systeme reussie (signature '{signature}')",
                    )
                    break
            except requests.RequestException:
                pass

    # ==========================================================
    # 4. BONUS COURS : XML EXTERNAL ENTITIES (XXE)
    # ==========================================================
    def scan_xxe(self, endpoint: str = "/xml") -> None:
        if self._is_stopped():
            return
        target_url = f"{self.base_url}{endpoint}"
        self._log(f"Test XXE sur {target_url}...")

        xxe_payloads = [
            (
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE test [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><root>&xxe;</root>',
                "root:",
            ),
            (
                '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE test [ <!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini"> ]><root>&xxe;</root>',
                "[extensions]",
            ),
        ]

        headers = {"Content-Type": "application/xml"}
        for payload, signature in xxe_payloads:
            if self._is_stopped():
                return
            try:
                res = self.session.post(
                    target_url, data=payload, headers=headers, timeout=5, allow_redirects=False
                )
                if signature.lower() in res.text.lower():
                    self._add_finding(
                        module="OWASP-XXE",
                        vulnerability="XML External Entity (XXE) Injection",
                        target=target_url,
                        severity="HIGH",
                        detail=f"Divulgation de fichier local via entite externe (signature '{signature}')",
                    )
                    break
            except requests.RequestException:
                pass

    def run_all(
            self,
            enable_sql: bool = True,
            enable_xss: bool = True,
            enable_idor: bool = True,
            enable_xxe: bool = True,
    ) -> list[dict]:
        self.results = []
        self._update_progress(5)
        self._log(f"Demarrage du scan OWASP Top 10 sur {self.base_url}")

        endpoint = self.custom_path or "/search"
        param = list(self.custom_params.keys())[0] if self.custom_params else "q"

        if enable_sql:
            self.scan_sqli(endpoint=endpoint, param=param)
        self._update_progress(35)

        if enable_xss:
            self.scan_xss(endpoint=endpoint, param=param)
        self._update_progress(65)

        if enable_idor:
            idor_ep = endpoint if "id" in self.custom_params else "/profile"
            self.scan_access_control(idor_endpoint=idor_ep, id_param="id")
        self._update_progress(85)

        if enable_xxe:
            self.scan_xxe(endpoint="/xml")
        self._update_progress(100)

        self._log(f"Scan termine. {len(self.results)} faille(s) detectee(s).")
        return self.results


# ==========================================================
# POINT D'ENTRÉE DÉTECTÉ PAR ui/app_window.py (_find_run_callable)
# ==========================================================
def scan(
        target: str,
        base_target: Optional[str] = None,
        sql: bool = True,
        xss: bool = True,
        idor: bool = True,
        xxe: bool = True,
        stop_event: Optional[threading.Event] = None,
        log_callback: Optional[Callable[[str], None]] = None,
        progress_callback: Optional[Callable[[float], None]] = None,
        finding_callback: Optional[Callable[[dict], None]] = None,
        **_ignored,
) -> list[dict]:
    with OWASPScanner(
            target_url=target,
            base_target=base_target,
            log_callback=log_callback,
            progress_callback=progress_callback,
            finding_callback=finding_callback,
            stop_event=stop_event,
    ) as scanner:
        return scanner.run_all(enable_sql=sql, enable_xss=xss, enable_idor=idor, enable_xxe=xxe)


if __name__ == "__main__":
    findings = scan("http://127.0.0.1:5000/search?q=test")
    for item in findings:
        print(item)