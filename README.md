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

Un module doit rendre exactement deux résultats (un par attaque), y compris lorsqu'une attaque est protégée ou n'a pas pu être effectuée. Les modules qui échouent, ne sont pas disponibles ou ne respectent pas ce contrat sont signalés `FAILED`, sans être présentés comme des succès.

### Rapport (membre 5)

Si `utils.reporter` expose `generate_report(discovery, findings, output_dir)`, l'interface l'utilise. Cette fonction doit retourner `(html_path, json_path)`. En attendant sa disponibilité, l'interface produit elle-même les deux rapports dans `reports/`.

## Prérequis

- Python 3.10 ou plus récent recommandé.
- `tkinter` disponible dans l'installation de Python.
- `requests` et `beautifulsoup4` pour le crawler de reconnaissance.

Sur certaines distributions Linux, `tkinter` doit être installé séparément (par exemple `python3-tk`). Si le crawler n'est pas encore installé dans l'environnement :

```bash
python -m pip install requests beautifulsoup4
```

## Lancer l'application

À partir de la racine du dépôt :

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install requests beautifulsoup4
python main.py
```

Si `.venv` existe déjà, activez-le puis lancez `python main.py`.

### Linux ou macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install requests beautifulsoup4
python main.py
```

La fenêtre démarre sur `http://127.0.0.1:5000`. Le crawler et les modules des autres membres doivent être présents pour que la campagne complète puisse s'exécuter.

## Utilisation

1. Démarrez votre cible de démonstration locale.
2. Lancez `python main.py`, vérifiez la cible proposée, puis cliquez sur **Découvrir** pour afficher sa cartographie.
3. Cliquez sur **Lancer la campagne** et confirmez. Les modules sont exécutés dans des threads séparés et doivent vérifier `stop_event` pour s'interrompre proprement.
4. Consultez les résultats et le chemin des rapports HTML/JSON générés sous `reports/`.

## Tests

Exécuter les tests automatisés avec :

```bash
python -m unittest discover -s tests -v
```
