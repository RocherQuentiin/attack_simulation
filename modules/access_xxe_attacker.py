"""Membre 4 : contrôle hors ligne des observations QA du banc local."""

from urllib.parse import urljoin, urlsplit

from ui.campaign import validate_local_target


CHECKS = (
    ("Contrôle d'accès (IDOR et fichiers)", "A01:2025 - Broken Access Control",
     ("object", "file"),
     "Vérifier les droits sur chaque objet et limiter les fichiers à une liste autorisée."),
    ("XXE - politique XML", "A05:2025 - Injection", ("xml",),
     "Interdire les DTD et désactiver la résolution des entités externes."),
)


def _origin(url):
    return url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80)


def _observations(target, discovery, stop_event):
    """Les champs part4_qa proviennent du banc de tests, jamais du HTML."""
    origin = _origin(urlsplit(target))
    for group in ("pages", "url_params", "forms"):
        entries = discovery.get(group, [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if stop_event and stop_event.is_set():
                return
            if not isinstance(entry, dict):
                continue
            qa = entry.get("part4_qa")
            location = entry.get("action") if group == "forms" else entry.get("url")
            if not isinstance(qa, dict) or not isinstance(location, str) or not location:
                continue
            try:
                endpoint = urlsplit(urljoin(target + "/", location))
                if endpoint.username is not None or _origin(endpoint) != origin:
                    continue
            except ValueError:
                continue
            # Ne jamais recopier les paramètres, cookies ou contenus dans le rapport.
            yield endpoint._replace(query="", fragment="").geturl(), qa


def _evaluate(qa):
    kind = qa.get("kind")
    if kind in ("object", "file"):
        # Contrôle positif et contrôle négatif sur des données synthétiques.
        if qa.get("allowed_read") is not True:
            return "FAILED", "lecture de référence non validée"
        if qa.get("forbidden_read") is True:
            return "VULNERABLE", "lecture interdite accordée"
        if qa.get("forbidden_read") is False:
            return "PROTECTED", "lecture autorisée réussie et lecture interdite refusée"
    elif kind == "xml":
        if qa.get("valid_xml_accepted") is not True:
            return "FAILED", "XML de référence non validé"
        if qa.get("external_entity_resolved") is True:
            return "VULNERABLE", "résolution externe constatée par le banc QA"
        if qa.get("dtd_rejected") is True and qa.get("external_resolution_disabled") is True:
            return "PROTECTED", "DTD refusée et résolution externe désactivée"
    return "FAILED", "observations insuffisantes"


def run(target, discovery, stop_event=None, log_callback=None, progress_callback=None):
    """Deux résultats de campagne. Aucune requête, même en présence d'une URL."""
    findings = []
    try:
        target = validate_local_target(target)
    except (ValueError, AttributeError, TypeError):
        target = ""
    data = discovery if isinstance(discovery, dict) else {}
    observations = list(_observations(target, data, stop_event)) if target else []
    for index, (name, category, kinds, fix) in enumerate(CHECKS, 1):
        seen = set()
        evidence = []
        statuses = []
        for endpoint, qa in observations:
            if stop_event and stop_event.is_set():
                break
            kind = qa.get("kind")
            if kind not in kinds:
                continue
            seen.add(kind)
            status, proof = _evaluate(qa)
            statuses.append(status)
            evidence.append(f"{kind} {endpoint} : {proof}")
        stopped = stop_event and stop_event.is_set()
        missing = sorted(set(kinds) - seen)
        status = "FAILED"
        if stopped:
            evidence = ["Contrôle interrompu."]
        elif not target:
            evidence = ["Cible locale invalide."]
        else:
            if missing:
                evidence.append("Preuves QA manquantes : " + ", ".join(missing))
            if "VULNERABLE" in statuses:
                status = "VULNERABLE"
            elif not missing and "FAILED" not in statuses:
                status = "PROTECTED"
        findings.append({
            "author": "Membre 4",
            "attack_name": name,
            "owasp_category": category,
            "target": target.split("?")[0].split("#")[0],
            "status": status,
            "severity": "HIGH" if status == "VULNERABLE" else "LOW",
            "payload": "Relecture QA locale, aucune requête envoyée",
            "proof": " | ".join(evidence),
            "remediation": fix,
        })
        if log_callback:
            log_callback(f"[Membre 4] {name} : {status} — {findings[-1]['proof']}")
        if progress_callback and not stopped:
            progress_callback(index * 50)
    return findings
