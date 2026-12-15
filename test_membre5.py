"""Test manuel de la partie Membre 5 : crawl, attaques bas niveau, rapport.

Prerequis : lancer la cible dans un autre terminal (python target_app/app.py),
puis executer : python test_membre5.py
"""

from utils.crawler import WebCrawler
from modules import lowlevel_exception_attacker as m5
from utils import reporter

TARGET = "http://127.0.0.1:5000"

carto = WebCrawler(TARGET, log_callback=print).crawl()

findings = m5.run(target=TARGET, crawl=carto, log_callback=print)

print(f"\n{len(findings)} faille(s) detectee(s) :")
for f in findings:
    print(f"  [{f['severity']}] {f['attack_name']} -> {f['target']}")

reporter.export_json(findings, "rapport_demo.json", carto)
reporter.export_html(findings, "rapport_demo.html", carto)
print("\nRapport ecrit : rapport_demo.html")
