# Attack Simulation Tool

Application de bureau Python pour cartographier une application de démonstration locale, lancer la campagne de tests de l'équipe et produire un rapport HTML/JSON.

> **Périmètre de sécurité :** l'interface et les modules du membre 1 refusent les cibles autres que `localhost` et les adresses loopback. Utilisez exclusivement une application locale que vous êtes autorisé à tester.

## Fonctionnalités prévues

- **Reconnaissance :** pages, formulaires, paramètres d'URL et cookies affichés avant les tests.
- **Campagne :** lancement des modules des cinq membres dans des threads séparés, avec arrêt coopératif et progression.
- **Résultats :** tableau conforme au contrat d'équipe avec statut, gravité, payload, preuve et remédiation.
- **Rapport final :** génération automatique HTML et JSON à la fin de la campagne, incluant la cartographie et une synthèse par gravité/statut.
- **Audits du membre 1 :** contrôle des attributs des cookies et vérification HEAD de chemins sensibles. Le contenu des réponses des chemins n'est pas téléchargé.

La vérification de rotation de session après connexion et du rejeu après déconnexion demande un contexte authentifié ; le crawler ne fournit pas d'identifiants selon son contrat actuel. Ces deux vérifications seront indiquées comme non évaluées plutôt que déclarées protégées.

## Contrats d'intégration

### Crawler (membre 5)

Le pipeline attend `utils.crawler.WebCrawler(target).crawl()` et un dictionnaire avec ces listes :

```python
{
    "pages": [],
    "forms": [],
    "url_params": [],
    "cookies": [],
}
```

Le crawler peut utiliser `requests` et `beautifulsoup4` pour la reconnaissance. La découverte seule reste limitée à une cible loopback par l'interface.

### Modules d'attaque (membres 1 à 5)

Les modules attendus sont :

- `modules.auth_attacker`
- `modules.injection_attacker`
- `modules.access_xxe_attacker`
- `modules.lowlevel_exception_attacker`
- `modules.config_session_attacker`

Chaque module doit fournir `run()` (ou `run_attack()`, `scan()` ou `test()`), accepter les paramètres nécessaires parmi `target`, `discovery`, `stop_event`, `log_callback`, `progress_callback`, et retourner une liste de résultats. Un résultat respecte ce format :

```python
{
    "author": "Membre 1",
    "attack_name": "Session Cookie Audit",
    "owasp_category": "A07:2025 - Authentication Failures",
    "target": "http://127.0.0.1:5000/",
    "status": "VULNERABLE",  # VULNERABLE, PROTECTED ou FAILED
    "severity": "MEDIUM",    # LOW, MEDIUM, HIGH ou CRITICAL
    "payload": "Inspection des attributs Set-Cookie",
    "proof": "Attribut HttpOnly absent",
    "remediation": "Configurer HttpOnly et renouveler l'identifiant de session.",
}
```

Le nombre de résultats n'est pas limité : chaque résultat retourné par un module est conservé dans le rapport. Un module peut renvoyer plusieurs observations, notamment pour différents endpoints ou paramètres. Les modules qui échouent ou ne sont pas disponibles sont signalés `FAILED`, sans être présentés comme des succès.

### Rapport (membre 5)

Si `utils.reporter` expose `generate_report(discovery, findings, output_dir)`, l'interface l'utilise. Cette fonction doit retourner `(html_path, json_path)`. En attendant sa disponibilité, l'interface produit elle-même les deux rapports dans `reports/`.

## Prérequis

- Python 3.10 ou plus récent recommandé.
- `tkinter` disponible dans l'installation de Python.
- `requests` et `beautifulsoup4` pour le crawler, `Flask` pour la cible de démonstration.

L'interface seule ne nécessite que `tkinter`. La cible (`target_app/`), le crawler et les modules requièrent les dépendances externes :

```bash
pip install -r requirements.txt
```

Sur certaines distributions Linux, `tkinter` doit être installé séparément (par exemple `python3-tk`).

## Lancer l'application

À partir de la racine du dépôt :

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

### Linux ou macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

La fenêtre démarre sur `http://127.0.0.1:5000`. Le crawler et les modules des autres membres doivent être présents pour que la campagne complète puisse s'exécuter.

## Utilisation

1. Démarrez votre cible de démonstration locale.
2. Lancez `python main.py`, vérifiez la cible proposée, puis cliquez sur **Découvrir** pour afficher sa cartographie.
3. Cliquez sur **Lancer la campagne** et confirmez. Les modules sont exécutés dans des threads séparés et doivent vérifier `stop_event` pour s'interrompre proprement.
4. Consultez les résultats et le chemin des rapports HTML/JSON générés sous `reports/`.

## Application cible de démonstration (`target_app/`)

Pour tester l'outil sans attaquer un système tiers, le dépôt fournit une application web **volontairement vulnérable** servant de cible locale. Elle expose une route vulnérable par type d'attaque (login, recherche SQLi/XSS, commentaires XSS stocké, profil IDOR, path traversal, echo buffer overflow / format string, fichiers sensibles, XXE).

> ⚠️ Failles **intentionnelles**. Ne jamais exposer sur un réseau public : usage strictement local et pédagogique.

```bash
python target_app/app.py          # http://127.0.0.1:5000
```

### Interrupteur de sécurité (`ENABLE_SECURITY`)

| Commande | Mode | Résultat attendu |
|---|---|---|
| `python target_app/app.py` | **Vulnérable** | l'outil détecte les failles |
| `ENABLE_SECURITY=1 python target_app/app.py` | **Sécurisé** | l'outil ne détecte plus rien |

Sous Windows PowerShell, le mode sécurisé se lance avec `$env:ENABLE_SECURITY=1; python target_app/app.py`.

## Partie Membre 5

- `utils/crawler.py` : `WebCrawler` cartographie la cible (pages, formulaires, paramètres, cookies) avant les attaques.
- `modules/lowlevel_exception_attacker.py` : 2 attaques bas niveau en Python natif (Buffer Overflow / Format String ; A10 Exceptional Conditions / Resource Exhaustion). `run(target, discovery)` retourne exactement 2 résultats.
- `utils/reporter.py` : `generate_report(discovery, findings, output_dir)` → `(html_path, json_path)` (rapport final HTML + JSON dans `reports/`).

### Tester la partie Membre 5

```bash
python target_app/app.py      # terminal 1 (cible)
python test_membre5.py        # terminal 2 : crawl + attaques + rapport
```

`python utils/crawler.py` affiche la cartographie JSON de la cible.

## Scénario de démonstration (5–10 min)

1. `pip install -r requirements.txt`.
2. Lancer la cible vulnérable : `python target_app/app.py` (terminal 1).
3. Lancer l'interface : `python main.py` (terminal 2).
4. **Découvrir** la cible → cartographie affichée.
5. **Lancer la campagne** → les 5 modules s'exécutent, le rapport HTML/JSON est écrit dans `reports/`.
6. Ouvrir le rapport et commenter les failles par gravité.
7. Arrêter la cible, la relancer en mode sécurisé (`ENABLE_SECURITY=1`), relancer la campagne → plus aucune faille.

## Structure actuelle

```text
main.py                 Point d'entrée
ui/
  app_window.py         Interface graphique
  campaign.py           Orchestration crawler + campagne (membre 1)
  reporting.py          Pont vers le rapport (membre 1)
modules/
  lowlevel_exception_attacker.py  2 attaques bas niveau (membre 5)
  config_session_attacker.py      Session & configuration (membre 1)
  ...                   Autres modules (membres 2, 3, 4)
utils/
  crawler.py            Crawler de reconnaissance (membre 5)
  reporter.py           Rapport final JSON / HTML (membre 5)
target_app/
  app.py                Cible volontairement vulnérable (membre 5)
tests/                  Tests automatisés
test_membre5.py         Test manuel de la partie membre 5
requirements.txt        Dépendances
docs/                   Fiches de mission
```

## Tests

```bash
python -m unittest discover -s tests -v
```
