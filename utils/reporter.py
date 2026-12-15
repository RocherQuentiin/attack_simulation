"""
================================================================================
 Membre 5 — Module de Reporting (Generateur de rapports d'audit)
================================================================================
Transforme la liste des failles detectees par l'outil en deux livrables :

  * Export JSON  : sauvegarde brute horodatee (archivage / preuve).
  * Export HTML  : rapport d'audit lisible contenant :
        - un resume statistique (nombre de failles High / Medium / Low),
        - le detail de chaque faille et sa preuve technique (payload),
        - les mesures preventives associees, issues du cours.

------------------------------------------------------------------------------
 CONTRAT D'INTERFACE AVEC LA GUI (Membre 1)
------------------------------------------------------------------------------
L'interface graphique (ui/app_window.py) importe dynamiquement ce module et
appelle, selon l'extension choisie par l'utilisateur :

    export_json(results, output_path) -> str   (chemin du fichier ecrit)
    export_html(results, output_path) -> str   (chemin du fichier ecrit)

ou `results` est une liste de dictionnaires au format standardise :

    {
        "module":        "OWASP-SQLi",
        "vulnerability": "SQL Injection (Error-based)",
        "target":        "http://127.0.0.1:5000/search",
        "severity":      "HIGH",          # HIGH | MEDIUM | LOW
        "detail":        "Payload: ' OR 1=1 --"
    }

Les deux fonctions RETOURNENT le chemin du fichier genere (attendu par la GUI).
================================================================================
"""

import html
import json
from datetime import datetime

# ------------------------------------------------------------------------------
# Base de connaissances : mesures preventives par type de faille (cours)
# ------------------------------------------------------------------------------
# On associe des mots-cles (recherches dans "module" + "vulnerability") a une
# liste de recommandations defensives vues en cours. La premiere correspondance
# gagne ; sinon on retombe sur des recommandations generiques.

PREVENTIVE_MEASURES = [
    (
        ("sql", "sqli", "injection sql"),
        [
            "Utiliser des requetes preparees / parametrees (prepared statements).",
            "Recourir a un ORM qui echappe automatiquement les entrees.",
            "Appliquer le principe du moindre privilege sur le compte de base de donnees.",
            "Valider les entrees par liste blanche (type, longueur, format).",
        ],
    ),
    (
        ("xss", "cross-site"),
        [
            "Encoder les sorties selon le contexte HTML (ex: html.escape()).",
            "Mettre en place une Content Security Policy (CSP) stricte.",
            "Valider les entrees par liste blanche et refuser les balises actives.",
            "Positionner les cookies en HttpOnly pour limiter le vol de session.",
        ],
    ),
    (
        ("idor", "access control", "broken access", "autorisation", "acces"),
        [
            "Verifier l'autorisation cote serveur a chaque acces a un objet.",
            "Lier chaque ressource a la session de l'utilisateur authentifie.",
            "Utiliser des references indirectes (UUID) plutot que des id sequentiels.",
            "Appliquer un modele 'deny by default' (tout interdit sauf autorise).",
        ],
    ),
    (
        ("auth", "brute", "credential", "login", "mot de passe", "password"),
        [
            "Verrouiller le compte apres N echecs (Account Lockout).",
            "Limiter le debit des tentatives (Rate Limiting / HTTP 429).",
            "Imposer une authentification multi-facteurs (MFA).",
            "Exiger des mots de passe robustes et ajouter un CAPTCHA apres echecs.",
        ],
    ),
    (
        ("buffer", "overflow", "debordement"),
        [
            "Valider et borner strictement la taille des entrees.",
            "Privilegier des fonctions sures (strncpy, snprintf) ou des langages a memoire geree.",
            "Activer les protections compilateur (canaris de pile, ASLR, DEP/NX).",
        ],
    ),
    (
        ("format string", "format", "printf"),
        [
            "Ne jamais passer une entree utilisateur comme chaine de format.",
            "Utiliser des formats constants : printf(\"%s\", entree) et non printf(entree).",
            "Activer les avertissements compilateur (-Wformat -Wformat-security).",
        ],
    ),
    (
        ("xxe", "xml"),
        [
            "Desactiver la resolution des entites externes (XXE) dans le parseur XML.",
            "Interdire les declarations DOCTYPE dans les documents recus.",
            "Preferer des formats plus simples (JSON) quand c'est possible.",
        ],
    ),
    (
        ("traversal", "path", "lfi", "fichier"),
        [
            "Valider les chemins par liste blanche et neutraliser les sequences '../'.",
            "Confiner les acces fichiers a un repertoire racine (chroot / sandbox).",
        ],
    ),
]

GENERIC_MEASURES = [
    "Valider et assainir systematiquement toutes les entrees (liste blanche).",
    "Appliquer le principe de defense en profondeur.",
    "Journaliser et surveiller les comportements anormaux.",
]

# Ordre et couleurs de gravite
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEVERITY_COLOR = {"HIGH": "#c0392b", "MEDIUM": "#e67e22", "LOW": "#27ae60"}


# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

def _normalize_severity(value):
    """Ramene la gravite a HIGH / MEDIUM / LOW (MEDIUM par defaut)."""
    sev = str(value or "").strip().upper()
    return sev if sev in SEVERITY_ORDER else "MEDIUM"


def _measures_for(finding):
    """Retourne la liste des mesures preventives adaptees a une faille."""
    haystack = (str(finding.get("module", "")) + " " + str(finding.get("vulnerability", ""))).lower()
    for keywords, measures in PREVENTIVE_MEASURES:
        if any(keyword in haystack for keyword in keywords):
            return measures
    return GENERIC_MEASURES


def _count_by_severity(results):
    """Compte les failles par gravite."""
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in results:
        counts[_normalize_severity(finding.get("severity"))] += 1
    return counts


# ------------------------------------------------------------------------------
# Export JSON
# ------------------------------------------------------------------------------

def export_json(results, output_path):
    """
    Sauvegarde brute des resultats au format JSON, avec horodatage.
    Retourne le chemin du fichier ecrit (attendu par la GUI).
    """
    results = list(results or [])
    payload = {
        "tool": "Application Automatic Attacks Simulation Tool",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "summary": _count_by_severity(results),
        "total": len(results),
        "findings": results,
    }
    with open(output_path, "w", encoding="utf-8") as fichier:
        json.dump(payload, fichier, ensure_ascii=False, indent=2)
    return output_path


# ------------------------------------------------------------------------------
# Export HTML (rapport d'audit)
# ------------------------------------------------------------------------------

def export_html(results, output_path):
    """
    Genere un rapport d'audit HTML lisible (resume + details + mesures).
    Retourne le chemin du fichier ecrit (attendu par la GUI).
    """
    results = list(results or [])
    # Tri par gravite decroissante pour que les failles critiques soient en tete
    results_sorted = sorted(
        results, key=lambda f: SEVERITY_ORDER.get(_normalize_severity(f.get("severity")), 1)
    )

    counts = _count_by_severity(results)
    generated_at = datetime.now().strftime("%d/%m/%Y a %H:%M:%S")

    # --- Cartes de resume statistique ---
    cards = ""
    for sev in ("HIGH", "MEDIUM", "LOW"):
        cards += (
            f'<div class="card" style="border-top:4px solid {SEVERITY_COLOR[sev]}">'
            f'<div class="count" style="color:{SEVERITY_COLOR[sev]}">{counts[sev]}</div>'
            f'<div class="label">{sev}</div></div>'
        )

    # --- Detail de chaque faille ---
    if results_sorted:
        rows = ""
        for i, finding in enumerate(results_sorted, start=1):
            sev = _normalize_severity(finding.get("severity"))
            color = SEVERITY_COLOR[sev]
            measures = "".join(f"<li>{html.escape(m)}</li>" for m in _measures_for(finding))
            rows += f"""
            <tr>
              <td>{i}</td>
              <td>{html.escape(str(finding.get("module", "")))}</td>
              <td>{html.escape(str(finding.get("vulnerability", "")))}</td>
              <td>{html.escape(str(finding.get("target", "")))}</td>
              <td><span class="badge" style="background:{color}">{sev}</span></td>
              <td><code>{html.escape(str(finding.get("detail", "")))}</code></td>
              <td><ul class="measures">{measures}</ul></td>
            </tr>"""
        table = f"""
        <table>
          <thead>
            <tr>
              <th>#</th><th>Module</th><th>Vulnerabilite</th><th>Cible / Endpoint</th>
              <th>Gravite</th><th>Preuve (Payload)</th><th>Mesures preventives</th>
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>"""
    else:
        table = '<p class="empty">Aucune faille detectee. '\
                "Si l'application testee est en mode securise, c'est le resultat attendu.</p>"

    document = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Rapport d'audit - Attack Simulation Tool</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #f4f6f8; color: #2c3e50; }}
    header {{ background: #1f2d3d; color: #fff; padding: 24px 32px; }}
    header h1 {{ margin: 0 0 4px; font-size: 22px; }}
    header p {{ margin: 0; color: #aeb8c2; font-size: 13px; }}
    main {{ padding: 24px 32px; }}
    .cards {{ display: flex; gap: 16px; margin-bottom: 28px; }}
    .card {{ background: #fff; border-radius: 8px; padding: 18px 28px; text-align: center;
             box-shadow: 0 1px 3px rgba(0,0,0,.1); min-width: 90px; }}
    .card .count {{ font-size: 34px; font-weight: 700; }}
    .card .label {{ font-size: 12px; letter-spacing: 1px; color: #7f8c8d; }}
    table {{ border-collapse: collapse; width: 100%; background: #fff;
             border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
    th, td {{ border-bottom: 1px solid #e1e5ea; padding: 10px 12px; text-align: left;
              vertical-align: top; font-size: 13px; }}
    th {{ background: #ecf0f3; font-size: 12px; text-transform: uppercase; letter-spacing: .5px; }}
    code {{ background: #f0f2f4; padding: 2px 5px; border-radius: 4px; font-size: 12px;
            word-break: break-all; }}
    .badge {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 700; }}
    ul.measures {{ margin: 0; padding-left: 16px; }}
    ul.measures li {{ margin-bottom: 3px; }}
    .empty {{ background: #fff; padding: 24px; border-radius: 8px; text-align: center; color: #7f8c8d; }}
    footer {{ padding: 16px 32px; color: #95a5a6; font-size: 12px; }}
  </style>
</head>
<body>
  <header>
    <h1>Rapport d'audit de securite</h1>
    <p>Application Automatic Attacks Simulation Tool &middot; Genere le {generated_at}</p>
  </header>
  <main>
    <section class="cards">
      {cards}
      <div class="card" style="border-top:4px solid #34495e">
        <div class="count">{len(results)}</div>
        <div class="label">TOTAL</div>
      </div>
    </section>
    {table}
  </main>
  <footer>
    Document genere automatiquement a des fins pedagogiques (cours de securite logicielle).
  </footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as fichier:
        fichier.write(document)
    return output_path


# ------------------------------------------------------------------------------
# Execution autonome (pour la QA / test rapide hors interface)
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    # Jeu de donnees de demonstration pour verifier le rendu du rapport.
    demo = [
        {
            "module": "OWASP-SQLi",
            "vulnerability": "SQL Injection (Error-based)",
            "target": "http://127.0.0.1:5000/search",
            "severity": "HIGH",
            "detail": "Payload: ' OR 1=1 --  (fuite: sqlite3.OperationalError)",
        },
        {
            "module": "OWASP-XSS",
            "vulnerability": "Cross-Site Scripting (reflechi)",
            "target": "http://127.0.0.1:5000/search",
            "severity": "MEDIUM",
            "detail": "Payload: <script>alert('XSS')</script> reflechi sans encodage",
        },
        {
            "module": "OWASP-IDOR",
            "vulnerability": "Broken Access Control (IDOR)",
            "target": "http://127.0.0.1:5000/profile?id=2",
            "severity": "HIGH",
            "detail": "Acces aux donnees de l'utilisateur id=2 sans session",
        },
        {
            "module": "AUTH",
            "vulnerability": "Dictionary Attack reussie",
            "target": "http://127.0.0.1:5000/login",
            "severity": "HIGH",
            "detail": "admin:admin123 (aucun verrouillage de compte detecte)",
        },
        {
            "module": "FUZZ",
            "vulnerability": "Buffer Overflow (crash HTTP 500)",
            "target": "http://127.0.0.1:5000/echo",
            "severity": "MEDIUM",
            "detail": "Offset du plantage : input > 512 octets",
        },
    ]
    chemin_json = export_json(demo, "rapport_audit.json")
    chemin_html = export_html(demo, "rapport_audit.html")
    print("Rapport JSON genere :", chemin_json)
    print("Rapport HTML genere :", chemin_html)
