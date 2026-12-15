# Fiche de Mission — Membre 2 : Module Authentification (Brute Force & Credential Stuffing)

## 1. Contexte et Lien avec le Cours
Ce module cible la catégorie **OWASP A07 : Authentication Failures** vue en cours. L'objectif est de tester la robustesse des mécanismes de connexion face aux attaques automatisées (*Brute Force*, *Dictionary Attack* et *Credential Stuffing* via des listes d'identifiants compromis) et de vérifier si les exigences de sécurité (verrouillage de compte, limitation de débit) sont respectées.

## 2. Fichiers à ta charge
- `modules/auth_attacker.py`
- `wordlists/users.txt` et `wordlists/passwords.txt`

## 3. Fonctionnalités détaillées à développer

### A. Attaque par Dictionnaire & Credential Stuffing
- Lire les fichiers d'utilisateurs et de mots de passe.
- Envoyer des requêtes HTTP `POST` sur l'endpoint de connexion cible (ex: `/login`) en utilisant une `requests.Session()` pour conserver les cookies.
- Supporter également l'authentification **HTTP Basic Auth** (`requests.auth.HTTPBasicAuth`).
- **Détection de succès :** Identifier la réussite de la connexion via le code statut HTTP (`200` ou redirection `302`), l'apparition d'un cookie de session, ou un changement dans la taille/contenu de la réponse HTML.

### B. Mode Force Brute pure (Générateur)
- Utiliser `itertools.product` pour générer automatiquement des combinaisons courtes (ex: codes PIN à 4 chiffres `0000` à `9999` ou mots de passe alphanumériques courts) sans avoir besoin de fichier dictionnaire.

### C. Détection des contre-mesures (Exigences Non-Fonctionnelles)
En lien avec le cours sur les *Constraint/Negative Requirements*, ton module doit détecter si l'application se défend correctement :
- **Rate Limiting :** Détecter les réponses HTTP `429 Too Many Requests` ou un ralentissement volontaire du serveur.
- **Account Lockout :** Repérer les messages indiquant le blocage temporaire ou définitif du compte après $N$ échecs (ex: *"Account locked"*, *"Trop de tentatives"*).
- **CAPTCHA :** Détecter l'apparition d'un champ CAPTCHA dans le code HTML après plusieurs essais.

### D. Gestion des jetons anti-CSRF
- Avant d'envoyer un `POST` sur un formulaire protégé, parser la page de login (avec `BeautifulSoup` ou `re`) pour extraire un éventuel champ caché `csrf_token` et l'inclure dans la requête.

## 4. Bibliothèques Python recommandées
- `requests`
- `itertools` (natif Python)
- `beautifulsoup4` (optionnel, pour extraire les formulaires et tokens CSRF)