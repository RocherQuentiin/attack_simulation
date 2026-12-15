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

Aucune dépendance externe n'est actuellement nécessaire pour lancer l'interface. Sur certaines distributions Linux, `tkinter` doit être installé séparément (par exemple le paquet `python3-tk`).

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

## Structure actuelle

```text
main.py                 Point d'entrée
ui/
  __init__.py
  app_window.py         Interface graphique et orchestration des modules
modules/                Modules d'attaque (fournis par les membres de l'équipe)
utils/                  Utilitaires, dont le reporter (fourni par l'équipe)
docs/                   Fiches de mission de l'équipe
```
