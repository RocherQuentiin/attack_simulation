# Fiche de Mission — Membre 1 : Architecte, GUI & Audit Configuration / Session

## 1. Contexte et Règles du Projet
- **Architecture en 2 phases (Reconnaissance + Attaque) :**
  1. **Phase 1 — Reconnaissance (Parsing autorisé) :** L'outil explore l'application cible (via `requests` + `BeautifulSoup`) pour cartographier les pages, extraire tous les formulaires (`<form>`), les champs (`<input>`), les paramètres d'URL (`?id=...`) et les cookies.
  2. **Phase 2 — Attaques (100% codées à la main) :** Interdiction d'utiliser des outils ou librairies d'attaque existants. Chaque membre code ses **2 attaques** *from scratch* en exploitant les cibles découvertes lors de la Phase 1.
- **Livrable final :** Génération automatique d'un **rapport complet des attaques** à la fin de la campagne de tests.

## 2. Fichiers à ta charge
- `main.py` (Point d'entrée)
- `ui/app_window.py` (Interface graphique `tkinter`)
- `modules/config_session_attacker.py` (Tes 2 attaques dédiées)

## 3. Tes 2 Attaques à développer (100% Python Natif)

### Attaque 1 : Session Hijacking / Fixation & Audit des Cookies (OWASP A07)
- **Entrée depuis le Scanner :** Liste des cookies et formulaires de connexion découverts sur le site.
- **Exploitation (codée à la main via `http.client` / `urllib.request`) :**
  - Vérifier si l'identifiant de session (`Set-Cookie`) est renouvelé après connexion (détection de *Session Fixation*).
  - Vérifier l'absence des drapeaux de sécurité (`HttpOnly`, `Secure`, `SameSite`) exposant les sessions au vol via XSS.
  - Tester le rejeu d'un ancien cookie après déconnexion (*Improper Session Invalidation*).

### Attaque 2 : Security Misconfiguration & Enumeration de Fichiers Sensibles (OWASP A02)
- **Entrée depuis le Scanner :** URL racine et arborescence des liens découverts.
- **Exploitation (codée à la main via `urllib.request`) :**
  - Tester l'accès à des chemins critiques codés à la main (`/.git/config`, `/.env`, `/admin`, `/backup.zip`, `/phpinfo.php`, `/server-status`).
  - Analyser les codes HTTP (`200 OK`, `403 Forbidden`) et les en-têtes révélateurs (`Server`, `X-Powered-By`) pour identifier les fuites de configuration.

## 4. Responsabilités Architecte & GUI
- **Affichage de la cartographie :** Afficher dans l'interface les pages, formulaires et paramètres trouvés avant de lancer les attaques.
- **Exécution asynchrone & Rapport final :** Exécuter les 10 attaques dans des `threading.Thread` (avec mise à jour thread-safe via `self.after(0, ...)`) et déclencher la génération du **rapport final d'audit** dès la fin des tests.

## 5. Format de retour standardisé (Contrat d'équipe)
```python
{
    "author": "Membre 1",
    "attack_name": "Session Cookie Audit / Fixation",
    "owasp_category": "A07:2025 - Authentication Failures",
    "target": "http://127.0.0.1:5000/login",
    "status": "VULNERABLE",  # ou "PROTECTED" / "FAILED"
    "severity": "MEDIUM",    # LOW, MEDIUM, HIGH, CRITICAL
    "payload": "Inspect Set-Cookie header",
    "proof": "Cookie 'session_id' sans flag HttpOnly ni renouvellement post-login",
    "remediation": "Régénérer l'ID de session à la connexion et activer HttpOnly, Secure, SameSite."
}
```