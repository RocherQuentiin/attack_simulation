# Attack Simulation Tool

Application de bureau Python destinée à centraliser les tests de sécurité réalisés par les modules du projet. L'interface est construite avec `tkinter` et `ttk`, inclus avec la plupart des distributions Python.

> Utilisez cet outil uniquement sur des applications et systèmes que vous possédez ou pour lesquels vous avez reçu une autorisation explicite.

## Fonctionnalités de l'interface

- Champ de saisie d'une cible (URL ou adresse IP).
- Onglets pour l'authentification, les vulnérabilités Web (OWASP) et le fuzzing.
- Sélecteurs pour les dictionnaires d'utilisateurs et de mots de passe.
- Lancement d'un module dans un thread séparé, avec bouton d'arrêt et barre de progression.
- Console de logs et tableau des résultats (`module`, `vulnérabilité`, `cible`, `gravité`, `preuve`).
- Export des résultats en JSON ou HTML. Si le module `utils.reporter` est disponible, l'interface peut lui déléguer la génération des rapports.

Les modules d'attaque sont chargés dynamiquement lorsqu'on lance leur onglet :

- `modules.auth_attacker`
- `modules.owasp_scanner`
- `modules.fuzzer`

Ils doivent exposer une fonction `run()`, `run_attack()`, `scan()` ou `fuzz()`. Les fonctions peuvent accepter les paramètres propres à leur module, ainsi que `stop_event`, `log_callback` et `progress_callback`. Elles doivent retourner une liste de dictionnaires de résultats, par exemple :

```python
[
    {
        "module": "OWASP-SQLi",
        "vulnerability": "SQL Injection",
        "target": "http://127.0.0.1:5000/search",
        "severity": "HIGH",
        "detail": "Payload: exemple",
    }
]
```

Les modules d'attaque et le générateur de rapports sont développés séparément par les autres membres de l'équipe. En leur absence, l'interface s'ouvre, mais les scans correspondants ne sont pas exécutés.

## Prérequis

- Python 3.10 ou plus récent recommandé.
- `tkinter` disponible dans l'installation de Python.

L'interface seule ne nécessite que `tkinter`. En revanche, l'application cible de démonstration (`target_app/`) et les modules d'attaque requièrent des dépendances externes installées via :

```bash
pip install -r requirements.txt
```

Sur certaines distributions Linux, `tkinter` doit être installé séparément (par exemple le paquet `python3-tk`).

## Lancer l'application

À partir de la racine du dépôt :

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python main.py
```

Si l'environnement `.venv` existe déjà, activez-le puis lancez `python main.py`.

### Linux ou macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python main.py
```

Si l'environnement `.venv` existe déjà, activez-le puis lancez `python main.py`.

Vous pouvez aussi lancer directement l'application avec l'interpréteur Python choisi, sans activer un environnement virtuel :

```bash
python main.py
```

Sous Windows, utilisez `py main.py` si la commande `python` n'est pas configurée.

## Utilisation

1. Démarrez l'application avec la commande ci-dessus.
2. Saisissez l'adresse de la cible autorisée.
3. Sélectionnez l'onglet du module et configurez ses options. Pour l'authentification, les dictionnaires sont facultatifs selon le module utilisé.
4. Cliquez sur **Lancer**. Le bouton **Stop** demande au module d'interrompre son travail via un `threading.Event`; le module doit vérifier cet événement pour s'arrêter proprement.
5. Consultez les logs et les résultats affichés, puis cliquez sur **Exporter le rapport** pour sauvegarder les résultats.

## Application cible de démonstration (`target_app/`)

Pour tester l'outil sans attaquer un système tiers, le dépôt fournit une
application web **volontairement vulnérable** servant de cible locale. Elle
expose une route vulnérable par type d'attaque (login, recherche SQLi/XSS,
profil IDOR, echo buffer overflow / format string, XXE, pages restreintes).

> ⚠️ Cette application contient des failles **intentionnelles**. Elle ne doit
> jamais être exposée sur un réseau public : usage strictement local et pédagogique.

Lancer la cible (dans un terminal séparé de l'interface) :

```bash
python target_app/app.py          # http://127.0.0.1:5000
```

### Interrupteur de sécurité (`ENABLE_SECURITY`)

Une variable pilote l'activation des contre-mesures du cours (requêtes
paramétrées, `html.escape()`, limitation de taille, verrouillage de compte,
contrôle d'accès, rejet des entités XXE) :

| Commande | Mode | Résultat attendu |
|---|---|---|
| `python target_app/app.py` | **Vulnérable** | l'outil détecte toutes les failles |
| `ENABLE_SECURITY=1 python target_app/app.py` | **Sécurisé** | l'outil ne détecte plus rien |

Sous Windows PowerShell, le mode sécurisé se lance avec :

```powershell
$env:ENABLE_SECURITY=1; python target_app/app.py
```

## Génération des rapports (`utils/reporter.py`)

Le bouton **Exporter le rapport** de l'interface délègue à `utils.reporter` :

- **JSON** (`export_json`) : sauvegarde brute horodatée des résultats.
- **HTML** (`export_html`) : rapport d'audit lisible avec résumé statistique
  (High / Medium / Low), preuve technique (payload) et **mesures préventives**
  associées à chaque faille.

Un test rapide hors interface génère un rapport d'exemple :

```bash
python utils/reporter.py      # crée rapport_audit.json et rapport_audit.html
```

## Reconnaissance et attaques (Membre 5)

- `utils/crawler.py` : classe `WebCrawler` qui cartographie la cible (pages,
  formulaires, paramètres) avant les attaques, pour toute l'équipe.
- `modules/lowlevel_exception_attacker.py` : les 2 attaques bas niveau codées en
  Python natif (Buffer Overflow / Format String, puis A10 Exceptional Conditions
  / Resource Exhaustion).

### Tester la partie Membre 5

Dans un terminal, lancer la cible, puis dans un autre :

```bash
python target_app/app.py      # terminal 1 (cible)
python test_membre5.py        # terminal 2 : crawl + attaques + rapport_demo.html
```

Les composants se lancent aussi séparément : `python utils/crawler.py` affiche la
cartographie JSON de la cible.

## Scénario de démonstration (5–10 min)

1. **Installation** : `pip install -r requirements.txt`.
2. **Lancer la cible vulnérable** : `python target_app/app.py` (terminal 1).
3. **Lancer l'interface** : `python main.py` (terminal 2), cible `http://127.0.0.1:5000`.
4. **Authentification** : charger `wordlists/users.txt` et `wordlists/passwords.txt`,
   lancer l'attaque par dictionnaire → identifiants `admin:admin123` trouvés.
5. **Vulnérabilités Web** : lancer SQLi / XSS / IDOR sur `/search` et `/profile`.
6. **Fuzzing** : lancer le fuzzing sur `/echo` → crash HTTP 500 (buffer overflow)
   et fuite mémoire (format string).
7. **Rapport** : cliquer **Exporter le rapport** → ouvrir le fichier HTML généré.
8. **Preuve des contre-mesures** : arrêter la cible, la relancer en mode sécurisé
   (`ENABLE_SECURITY=1`), relancer les mêmes attaques → **plus aucune faille détectée**.

## Structure actuelle

```text
main.py                 Point d'entrée
ui/
  __init__.py
  app_window.py         Interface graphique et orchestration des modules
modules/
  __init__.py
  lowlevel_exception_attacker.py  2 attaques bas niveau (membre 5)
  ...                   Autres modules d'attaque (membres 2, 3, 4)
utils/
  __init__.py
  crawler.py            Crawler de reconnaissance (membre 5)
  reporter.py           Génération des rapports JSON / HTML (membre 5)
target_app/
  app.py                Application web cible volontairement vulnérable (membre 5)
test_membre5.py         Test manuel de la partie membre 5
requirements.txt        Dépendances du projet
docs/                   Fiches de mission de l'équipe
```
