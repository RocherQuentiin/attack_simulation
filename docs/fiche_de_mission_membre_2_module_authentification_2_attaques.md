# Fiche de Mission — Membre 2 : Module Authentification (2 Attaques)

## 1. Contexte et Règles du Projet
- **Utilisation des cibles découvertes :** Ton module reçoit automatiquement les formulaires de connexion (`action`, `method`, noms des champs `input` comme `username`/`email` et `password`, ainsi que d'éventuels champs cachés `type="hidden"`) extraits par le crawler (`BeautifulSoup`).
- **Règle d'or ("From Scratch" pour l'attaque) :** Si l'extraction HTML peut s'appuyer sur `BeautifulSoup`, toute la logique d'attaque (forçage des identifiants, gestion des sessions, détection des blocages) doit être codée à la main avec les modules natifs Python (`urllib.request`, `http.cookiejar`, `itertools`, `base64`, `time`).
- **Quota individuel :** **2 attaques** distinctes ciblant la catégorie **OWASP A07 : Authentication Failures**.

## 2. Fichiers à ta charge
- `modules/auth_attacker.py`
- `wordlists/users.txt` et `wordlists/passwords.txt`

## 3. Tes 2 Attaques à développer (100% Python Natif)

### Attaque 1 : Credential Stuffing & Dictionary Attack Automatisé sur Formulaires Détectés
- **Entrée depuis le Scanner :** Tout formulaire HTML contenant un champ `<input type="password">` découvert lors du crawl.
- **Implémentation native :**
  - Adapter dynamiquement les noms des champs `POST` en fonction de ceux trouvés dans le HTML (et récupérer automatiquement la valeur des jetons anti-CSRF `type="hidden"`).
  - Tester les paires `login:password` via `urllib.request` et `http.cookiejar.CookieJar`.
  - **Détection des contre-mesures du cours :** Identifier si l'application bloque l'attaque via un *Rate Limiting* (HTTP `429` ou ralentissement mesuré avec `time.perf_counter()`) ou un verrouillage de compte (*Account Lockout*).

### Attaque 2 : Brute Force Combinatoire & HTTP Basic Auth Attack
- **Entrée depuis le Scanner :** Endpoints renvoyant un code `401 Unauthorized` avec un en-tête `WWW-Authenticate: Basic` ou formulaires à code PIN.
- **Implémentation native :**
  - Générer dynamiquement les combinaisons de mots de passe courts ou codes PIN (`0000` à `9999`) via `itertools.product`.
  - Forger manuellement l'en-tête `Authorization: Basic <base64(user:pass)>` grâce au module natif `base64`.

## 4. Données à fournir au Rapport Final
Pour chacune de tes 2 attaques, retourne :
- L'URL du formulaire ciblé, les identifiants compromis trouvés (ou la preuve du blocage après $N$ tentatives) et le temps d'exécution.
- Les contre-mesures du cours : hachage fort (`Argon2`, `bcrypt`), salage unique, verrouillage de compte et MFA.