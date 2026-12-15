"""Rapport final d'audit (JSON + HTML) pour l'outil d'attaques.

La GUI appelle export_json(results, path) et export_html(results, path).
Chaque finding suit le format d'equipe :
{author, attack_name, owasp_category, target, status, severity, payload, proof, remediation}
"""

import html
import json
from datetime import datetime
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLOR = {"CRITICAL": "#7b241c", "HIGH": "#c0392b", "MEDIUM": "#e67e22", "LOW": "#27ae60"}
STATUS_COLOR = {"VULNERABLE": "#c0392b", "PROTECTED": "#27ae60", "FAILED": "#7f8c8d"}


def _severity(value):
    sev = str(value or "").strip().upper()
    return sev if sev in SEVERITY_ORDER else "MEDIUM"


def _canon(f):
    """Uniformise un finding (accepte aussi l'ancien format module/vulnerability/detail)."""
    detail = f.get("detail", "")
    return {
        "author": str(f.get("author", f.get("module", "Inconnu"))),
        "attack_name": str(f.get("attack_name", f.get("vulnerability", "Vulnerabilite"))),
        "owasp_category": str(f.get("owasp_category", "")),
        "target": str(f.get("target", "")),
        "status": str(f.get("status", "VULNERABLE")).upper(),
        "severity": _severity(f.get("severity")),
        "payload": str(f.get("payload", detail)),
        "proof": str(f.get("proof", detail)),
        "remediation": str(f.get("remediation", "Valider les entrees et appliquer la defense en profondeur.")),
    }


def _summary(findings):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f["status"] == "VULNERABLE":
            counts[f["severity"]] += 1
    return counts


def _cartography(crawl_map):
    crawl_map = crawl_map or {}
    return {
        "base_url": crawl_map.get("base_url", ""),
        "pages": len(crawl_map.get("pages", [])),
        "forms": len(crawl_map.get("forms", [])),
        "url_params": len(crawl_map.get("url_params", [])),
    }


def export_json(results, output_path, crawl_map=None):
    findings = [_canon(f) for f in (results or [])]
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "cartography": _cartography(crawl_map),
        "summary": _summary(findings),
        "total_findings": len(findings),
        "findings": findings,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return output_path


def export_html(results, output_path, crawl_map=None):
    findings = sorted((_canon(f) for f in (results or [])),
                      key=lambda f: SEVERITY_ORDER.get(f["severity"], 2))
    counts = _summary(findings)
    carto = _cartography(crawl_map)
    date = datetime.now().strftime("%d/%m/%Y a %H:%M:%S")

    cards = ""
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cards += (f'<div class="card" style="border-top:4px solid {SEVERITY_COLOR[sev]}">'
                  f'<div class="count" style="color:{SEVERITY_COLOR[sev]}">{counts[sev]}</div>'
                  f'<div class="label">{sev}</div></div>')

    if findings:
        rows = ""
        for i, f in enumerate(findings, 1):
            sc = STATUS_COLOR.get(f["status"], "#7f8c8d")
            rows += (f'<tr><td>{i}</td><td>{html.escape(f["author"])}</td>'
                     f'<td>{html.escape(f["attack_name"])}</td>'
                     f'<td>{html.escape(f["owasp_category"])}</td>'
                     f'<td>{html.escape(f["target"])}</td>'
                     f'<td><span class="badge" style="background:{sc}">{html.escape(f["status"])}</span></td>'
                     f'<td><span class="badge" style="background:{SEVERITY_COLOR[f["severity"]]}">{f["severity"]}</span></td>'
                     f'<td><code>{html.escape(f["payload"])}</code><br><small>{html.escape(f["proof"])}</small></td>'
                     f'<td>{html.escape(f["remediation"])}</td></tr>')
        table = ("<table><thead><tr><th>#</th><th>Auteur</th><th>Attaque</th><th>OWASP/CWE</th>"
                 "<th>Cible</th><th>Statut</th><th>Gravite</th><th>Preuve</th><th>Remediation</th>"
                 f"</tr></thead><tbody>{rows}</tbody></table>")
    else:
        table = '<p class="empty">Aucune faille remontee (resultat attendu en mode securise).</p>'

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
h2 {{ font-size: 16px; margin: 0 0 10px; }}
.cards {{ display: flex; gap: 16px; margin-bottom: 24px; }}
.card {{ background: #fff; border-radius: 8px; padding: 16px 26px; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,.1); min-width: 84px; }}
.card .count {{ font-size: 32px; font-weight: 700; }}
.card .label {{ font-size: 11px; letter-spacing: 1px; color: #7f8c8d; }}
.carto {{ background: #fff; border-radius: 8px; padding: 14px 20px; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
table {{ border-collapse: collapse; width: 100%; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
th, td {{ border-bottom: 1px solid #e1e5ea; padding: 9px 11px; text-align: left; vertical-align: top; font-size: 12.5px; }}
th {{ background: #ecf0f3; font-size: 11px; text-transform: uppercase; }}
code {{ background: #f0f2f4; padding: 2px 5px; border-radius: 4px; font-size: 11.5px; word-break: break-all; }}
small {{ color: #7f8c8d; }}
.badge {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 10.5px; font-weight: 700; }}
.empty {{ background: #fff; padding: 24px; border-radius: 8px; text-align: center; color: #7f8c8d; }}
footer {{ padding: 16px 32px; color: #95a5a6; font-size: 12px; }}
</style>
</head>
<body>
<header>
<h1>Rapport d'audit de securite</h1>
<p>Attack Simulation Tool &middot; Genere le {date}</p>
</header>
<main>
<section class="carto">
<h2>Cartographie de la cible</h2>
<p>Cible : <code>{html.escape(carto["base_url"] or "n/a")}</code></p>
<ul><li>{carto["pages"]} page(s)</li><li>{carto["forms"]} formulaire(s)</li><li>{carto["url_params"]} URL(s) a parametres</li></ul>
</section>
<h2>Synthese par gravite</h2>
<section class="cards">{cards}
<div class="card" style="border-top:4px solid #34495e"><div class="count">{len(findings)}</div><div class="label">TOTAL</div></div>
</section>
<h2>Detail des vulnerabilites</h2>
{table}
</main>
<footer>Document genere a des fins pedagogiques.</footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(document)
    return output_path


def generate_report(discovery, findings, output_dir="reports"):
    """Contrat appele par l'interface : ecrit les 2 rapports et retourne (html, json)."""
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = str(directory / f"audit_{stamp}.html")
    json_path = str(directory / f"audit_{stamp}.json")
    export_html(findings, html_path, discovery)
    export_json(findings, json_path, discovery)
    return html_path, json_path


if __name__ == "__main__":
    crawl = {"base_url": "http://127.0.0.1:5000", "pages": ["/", "/login"],
             "forms": [{}], "url_params": [{}, {}]}
    demo = [
        {"author": "Membre 3", "attack_name": "SQL Injection", "owasp_category": "A05 (CWE-89)",
         "target": "http://127.0.0.1:5000/search?q=", "status": "VULNERABLE", "severity": "CRITICAL",
         "payload": "q=' OR 1=1 --", "proof": "Fuite sqlite3.OperationalError", "remediation": "Requetes preparees."},
        {"author": "Membre 5", "attack_name": "Buffer Overflow", "owasp_category": "CWE-120",
         "target": "http://127.0.0.1:5000/echo?input=", "status": "VULNERABLE", "severity": "HIGH",
         "payload": "input=AAAA...", "proof": "Crash HTTP 500", "remediation": "Borner la taille."},
    ]
    print("JSON :", export_json(demo, "rapport_audit.json", crawl))
    print("HTML :", export_html(demo, "rapport_audit.html", crawl))
