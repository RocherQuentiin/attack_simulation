import importlib
import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path


def write_reports(
    discovery: dict,
    findings: list[dict],
    output_dir: str = "reports",
    log_callback=None,
) -> tuple[str, str]:
    try:
        reporter = importlib.import_module("utils.reporter")
    except ModuleNotFoundError as exc:
        if exc.name not in {"utils", "utils.reporter"}:
            raise
        reporter = None

    if reporter is not None:
        generate_report = getattr(reporter, "generate_report", None)
        if callable(generate_report):
            paths = generate_report(discovery, findings, output_dir)
            if not isinstance(paths, (tuple, list)) or len(paths) != 2:
                raise TypeError(
                    "utils.reporter.generate_report() doit retourner (html_path, json_path)."
                )
            return str(paths[0]), str(paths[1])
        if log_callback:
            log_callback(
                "utils.reporter ne fournit pas encore generate_report(); "
                "utilisation du générateur de secours de l'interface."
            )
    elif log_callback:
        log_callback(
            "utils.reporter indisponible; utilisation du générateur de secours de l'interface."
        )

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    report_data = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "discovery": discovery,
        "summary": {
            "pages": len(discovery.get("pages", [])),
            "forms": len(discovery.get("forms", [])),
            "url_params": len(discovery.get("url_params", [])),
            "findings": len(findings),
            "by_severity": dict(Counter(item.get("severity", "LOW") for item in findings)),
            "by_status": dict(Counter(item.get("status", "FAILED") for item in findings)),
        },
        "findings": findings,
    }

    json_path = directory / f"audit_{timestamp}.json"
    html_path = directory / f"audit_{timestamp}.html"
    json_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = []
    for item in findings:
        cells = (
            item.get("author", ""),
            item.get("attack_name", ""),
            item.get("owasp_category", ""),
            item.get("target", ""),
            item.get("status", ""),
            item.get("severity", ""),
            item.get("payload", ""),
            item.get("proof", ""),
            item.get("remediation", ""),
        )
        rows.append("<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells) + "</tr>")

    summary = report_data["summary"]
    table_headers = (
        "Auteur", "Attaque", "OWASP", "Cible", "Statut", "Gravité",
        "Payload", "Preuve", "Remédiation",
    )
    headers = "".join(f"<th>{html.escape(value)}</th>" for value in table_headers)
    summary_html = (
        f"<p>Pages : {summary['pages']} · Formulaires : {summary['forms']} · "
        f"Paramètres : {summary['url_params']} · Résultats : {summary['findings']}</p>"
        f"<p>Par gravité : {html.escape(json.dumps(summary['by_severity'], ensure_ascii=False))}</p>"
    )
    document = (
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
        "<title>Rapport d'audit</title><style>"
        "body{font-family:Arial,sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}"
        "th,td{border:1px solid #bbb;padding:.45rem;text-align:left;vertical-align:top}"
        "th{background:#eee}td{overflow-wrap:anywhere}</style></head><body>"
        "<h1>Rapport d'audit</h1>"
        f"<p>Généré le {html.escape(report_data['generated_at'])}</p>"
        f"{summary_html}<table><thead><tr>{headers}</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></body></html>"
    )
    html_path.write_text(document, encoding="utf-8")
    return str(html_path), str(json_path)
