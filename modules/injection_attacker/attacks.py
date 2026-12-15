import requests

from .constants import (
    BOOLEAN_PAIRS,
    ERROR_PAYLOADS,
    SQL_ERROR_PATTERNS,
    SSTI_PAYLOAD,
    SSTI_SIGNATURE,
    XSS_EXEC_PAYLOAD,
    XSS_PROBE,
)

# Ces fonctions prennent `attacker` (une instance de InjectionAttacker,
# voir core.py) en premier argument et utilisent ses methodes utilitaires
# (_send, _record, _similarity, _stopped) : c'est le meme comportement
# qu'avant le decoupage, juste deplace hors de la classe.


# ==========================================================
# 1. SQL INJECTION (Error-based & Boolean-based)
# ==========================================================
def test_sqli(attacker, point: dict) -> bool:
    vulnerable = False
    url, method, param = point["url"], point["method"], point["param"]

    # A. Error-based
    for payload in ERROR_PAYLOADS:
        if attacker._stopped():
            return vulnerable
        try:
            res = attacker._send(point, payload)
            for pattern in SQL_ERROR_PATTERNS:
                match = pattern.search(res.text)
                if match:
                    attacker._record(
                        attack_name=f"SQL Injection Error-Based ({method} '{param}')",
                        owasp_category="A03:2021 - Injection",
                        target=url,
                        status="VULNERABLE",
                        severity="HIGH",
                        payload=payload,
                        proof=f"Erreur SGBD exposee : '{match.group(0)}'",
                        remediation="Utiliser des requetes preparees (parametrees) et desactiver l'affichage des erreurs SQL.",
                    )
                    vulnerable = True
                    break
            if vulnerable:
                break
        except requests.RequestException:
            pass

    # B. Boolean-based
    if not vulnerable and not attacker._stopped():
        try:
            baseline = attacker._send(point, "zzNoMatch9f3")
            for t_pay, f_pay in BOOLEAN_PAIRS:
                if attacker._stopped():
                    break
                r_true = attacker._send(point, t_pay)
                r_false = attacker._send(point, f_pay)
                if r_true.status_code == 200 and r_false.status_code == 200:
                    sim_tf = attacker._similarity(r_true.text, r_false.text)
                    sim_tb = attacker._similarity(r_true.text, baseline.text)
                    sim_fb = attacker._similarity(r_false.text, baseline.text)
                    if sim_tf < 0.97 and min(sim_tb, sim_fb) < 0.97:
                        attacker._record(
                            attack_name=f"SQL Injection Boolean-Based ({method} '{param}')",
                            owasp_category="A03:2021 - Injection",
                            target=url,
                            status="VULNERABLE",
                            severity="HIGH",
                            payload=f"{t_pay} vs {f_pay}",
                            proof=f"Difference logique SQL detectee (similarite={sim_tf:.2f})",
                            remediation="Utiliser des requetes SQL parametrees via l'API de base de donnees.",
                        )
                        vulnerable = True
                        break
        except requests.RequestException:
            pass

    return vulnerable


# ==========================================================
# 2. XSS REFLECHI (sonde sans apostrophe + payload executable)
# ==========================================================
def test_xss(attacker, point: dict) -> bool:
    url, method, param = point["url"], point["method"], point["param"]
    try:
        res = attacker._send(point, XSS_PROBE)
        if "html" not in res.headers.get("Content-Type", "").lower():
            return False
        if XSS_PROBE not in res.text:
            return False

        res2 = attacker._send(point, XSS_EXEC_PAYLOAD)
        if XSS_EXEC_PAYLOAD in res2.text:
            csp_note = (
                " L'en-tete Content-Security-Policy est absent."
                if "Content-Security-Policy" not in res2.headers
                else ""
            )
            attacker._record(
                attack_name=f"Reflected XSS ({method} '{param}')",
                owasp_category="A03:2021 - Injection",
                target=url,
                status="VULNERABLE",
                severity="MEDIUM",
                payload=XSS_EXEC_PAYLOAD,
                proof=f"Caracteres <, >, \" reflechis sans echappement HTML dans la reponse.{csp_note}",
                remediation="Echapper toutes les sorties utilisateur (html.escape) et appliquer une Content-Security-Policy.",
            )
            return True
    except requests.RequestException:
        pass
    return False


# ==========================================================
# 3. SSTI (Server-Side Template Injection - Bonus Jinja2/Flask)
# ==========================================================
def test_ssti(attacker, point: dict) -> bool:
    url, method, param = point["url"], point["method"], point["param"]
    try:
        res = attacker._send(point, SSTI_PAYLOAD)
        if SSTI_SIGNATURE in res.text and "{{7*7}}" not in res.text:
            attacker._record(
                attack_name=f"Server-Side Template Injection ({method} '{param}')",
                owasp_category="A03:2021 - Injection",
                target=url,
                status="VULNERABLE",
                severity="HIGH",
                payload=SSTI_PAYLOAD,
                proof="Expression mathematique {{7*7}} evaluee cote serveur en '49'.",
                remediation="Ne jamais passer d'entrees utilisateur brutes dans render_template_string().",
            )
            return True
    except requests.RequestException:
        pass
    return False


# ==========================================================
# 4. CSP globale (demandee explicitement par la fiche de mission,
#    independante de la reflexion XSS point par point)
# ==========================================================
def check_csp(attacker, base_url: str) -> None:
    try:
        res = attacker.session.get(base_url, timeout=5, allow_redirects=False)
    except requests.RequestException:
        return

    if "Content-Security-Policy" in res.headers:
        attacker._record(
            attack_name="Content-Security-Policy Header",
            owasp_category="A05:2021 - Security Misconfiguration",
            target=base_url,
            status="PROTECTED",
            severity="LOW",
            payload="GET / (inspection des en-tetes)",
            proof=f"En-tete present : {res.headers['Content-Security-Policy']}",
            remediation="Maintenir une politique CSP restrictive.",
        )
    else:
        attacker._record(
            attack_name="Content-Security-Policy Header",
            owasp_category="A05:2021 - Security Misconfiguration",
            target=base_url,
            status="VULNERABLE",
            severity="LOW",
            payload="GET / (inspection des en-tetes)",
            proof="Aucun en-tete Content-Security-Policy renvoye par le serveur.",
            remediation="Ajouter un en-tete Content-Security-Policy en defense en profondeur contre le XSS.",
        )
