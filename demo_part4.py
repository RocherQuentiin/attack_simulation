"""Démonstration locale sur données fictives, sans serveur ni accès réseau."""

import argparse
from xml.parsers import expat

from modules.access_xxe_attacker import run
from ui.reporting import write_reports


class DtdRejected(Exception):
    pass


def _xml_observations():
    def reject_dtd(*args):
        raise DtdRejected

    def parse(document):
        parser = expat.ParserCreate()
        parser.StartDoctypeDeclHandler = reject_dtd
        disabled = parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
        parser.Parse(document, True)
        return bool(disabled) and parser.ExternalEntityRefHandler is None

    disabled = parse("<menu/>")
    rejected = False
    try:
        parse("<!DOCTYPE menu><menu/>")
    except DtdRejected:
        rejected = True
    # Aucun résolveur externe installé. Le document de test ne contient pas d'entité.
    return {"kind": "xml", "valid_xml_accepted": True, "dtd_rejected": rejected,
            "external_resolution_disabled": disabled}


def demo_discovery(misconfigured=False):
    owners = {"A": "Alice", "B": "Bob"}
    allowed_files = {"public.txt"}
    if misconfigured:
        allowed_files.add("private.txt")

    return {
        "pages": [
            {"url": "/demo/profile", "part4_qa": {
                "kind": "object", "allowed_read": owners["A"] == "Alice",
                "forbidden_read": owners["B"] == "Alice",
            }},
            {"url": "/demo/documents", "part4_qa": {
                "kind": "file", "allowed_read": "public.txt" in allowed_files,
                "forbidden_read": "private.txt" in allowed_files,
            }},
        ],
        "forms": [{"action": "/demo/xml", "part4_qa": _xml_observations()}],
        "url_params": [],
        "cookies": [],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--misconfigured", action="store_true",
                        help="Autoriser par erreur le document privé fictif.")
    args = parser.parse_args()
    discovery = demo_discovery(args.misconfigured)
    findings = run("http://localhost/demo", discovery)
    for label, row in zip(("Access control", "XML policy"), findings):
        print(f"[DEMO] {label}: {row['status']}")
    for path in write_reports(discovery, findings, output_dir="reports/demo_part4"):
        print(path)
