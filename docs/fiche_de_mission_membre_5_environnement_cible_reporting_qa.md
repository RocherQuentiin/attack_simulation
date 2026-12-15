# Fiche de Mission — Membre 5 : Environnement de Test, Reporting & Assurance Qualité (QA)

## 1. Contexte et Lien avec le Cours
Pour valider l'outil et réussir la démonstration devant l'enseignant, l'équipe a besoin d'une cible maîtrisée et d'un système de rapport professionnel. Ton rôle couvre trois piliers du cours :
1. **Banc d'essai vulnérable vs sécurisé** (illustration des mesures préventives : requêtes préparées, encodage HTML, verrouillage de compte).
2. **Génération de rapports d'audit** (classification des risques : *Low, Medium, High* et recommandations).
3. **Assurance Qualité (QA)** et coordination de la soutenance.

## 2. Fichiers à ta charge
- `target_app/app.py` (Application Web vulnérable locale en Flask)
- `utils/reporter.py` (Générateur de rapports)
- `README.md` et `requirements.txt`

## 3. Fonctionnalités détaillées à développer

### A. Application cible de démonstration (`target_app/app.py`)
Développer un mini-serveur Web local avec **Flask** contenant des routes vulnérables pour chaque membre de l'équipe :
- `POST /login` : Authentification par dictionnaire (avec un interrupteur/variable `ENABLE_SECURITY = False/True` pour activer le verrouillage de compte après 5 échecs).
- `GET /search?q=` : Vulnérable aux injections SQL (base SQLite en mémoire) et au XSS réfléchi.
- `GET /profile?id=` : Vulnérable à l'IDOR (affiche les infos d'autres utilisateurs sans vérifier la session).
- `GET /echo?input=` : Simule un débordement mémoire (crash HTTP 500 si `len(input) > 512`) et une faille Format String.
- **Mode Sécurisé (`ENABLE_SECURITY = True`) :** Implémenter les corrections du cours (requêtes SQL paramétrées, `html.escape()`, limitation de taille d'entrée) pour prouver en direct que l'outil ne détecte plus de faille une fois l'application corrigée.

### B. Module de Reporting (`utils/reporter.py`)
- **Export JSON :** Sauvegarde brute des résultats avec horodatage.
- **Export HTML (Rapport d'audit) :** Générer un fichier `rapport_audit.html` propre et lisible contenant :
  - Un résumé statistique (nombre de failles *High*, *Medium*, *Low*).
  - Le détail de chaque faille détectée et la preuve technique (*payload*).
  - **Les mesures préventives associées** issues du cours (ex: *Utiliser des requêtes préparées*, *Appliquer une Content Security Policy*, *Valider les entrées par liste blanche*).

### C. Recette (QA) & Scénario de Démonstration
- Vérifier que `pip install -r requirements.txt` et `python main.py` fonctionnent sur les ordinateurs de tous les membres (Windows/Linux/macOS).
- Rédiger le guide d'installation dans `README.md` et préparer le scénario de démo de 5-10 minutes.

## 4. Bibliothèques Python recommandées
- `flask` (pour l'application cible)
- `sqlite3` (natif Python, pour la base de données de test SQLi)
- `json`, `datetime`, `html` (natifs Python)