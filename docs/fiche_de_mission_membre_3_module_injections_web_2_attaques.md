# Fiche de Mission — Membre 3 : Module Injections Web (2 Attaques)

## 1. Contexte et Règles du Projet
- **Utilisation des cibles découvertes :** Ton module reçoit automatiquement toutes les surfaces d'attaque identifiées par le crawler (`BeautifulSoup`) : paramètres d'URL (`GET`), formulaires de recherche/commentaires (`POST`), et champs texte (`<input>`, `<textarea>`).
- **Règle d'or ("From Scratch" pour l'attaque) :** Aucune bibliothèque d'audit ou d'exploitation existante n'est autorisée. Toutes les charges utiles (payloads) et l'analyse des réponses doivent être codées à la main avec les modules standards Python (`urllib.request`, `urllib.parse`, `re`, `html`).
- **Quota individuel :** **2 attaques** distinctes ciblant la catégorie **OWASP A05 : Injection**.

## 2. Fichiers à ta charge
- `modules/injection_attacker.py`

## 3. Tes 2 Attaques à développer (100% Python Natif)

### Attaque 1 : Injection SQL Automatisée (SQLi — Error-Based & Boolean-Based, CWE-89)
- **Entrée depuis le Scanner :** Tous les paramètres `GET` et champs de formulaires `POST` découverts sur les pages.
- **Implémentation native :**
  - **Détection par erreur (*Error-Based*) :** Injecter des payloads syntaxiques (`'`, `"`, `' OR '1'='1`, `' UNION SELECT NULL--`) via `urllib.parse.urlencode` et détecter les signatures d'erreurs SGBD (`sqlite3.OperationalError`, `SQL syntax`, `mysql_fetch`) à l'aide de `re`.
  - **Détection booléenne (*Boolean-Based*) :** Comparer la taille exacte de la réponse HTTP entre `' AND 1=1--` et `' AND 1=2--` pour confirmer l'injection même sans message d'erreur affiché.

### Attaque 2 : Cross-Site Scripting Réfléchi & Stocké (XSS — CWE-79)
- **Entrée depuis le Scanner :** Tous les champs de saisie (`search`, `comment`, `profile`) et paramètres d'URL extraits des pages.
- **Implémentation native :**
  - Soumettre des payloads exécutables (`<script>alert('XSS')</script>`, `"><img src=x onerror=alert(1)>`, `<svg/onload=alert(1)>`).
  - Vérifier dans la réponse HTML (et lors d'une relecture de la page pour le XSS stocké) si le payload est **réfléchi tel quel** sans échappement des caractères `<`, `>`, `"`, `'`.
  - Vérifier l'absence de l'en-tête `Content-Security-Policy` (CSP).

## 4. Données à fournir au Rapport Final
Pour chacune de tes 2 attaques, retourne :
- Le formulaire ou paramètre ciblé, le payload exact ayant déclenché la faille et un extrait du code HTML/SQL prouvant la vulnérabilité.
- Les contre-mesures du cours : requêtes préparées (*Prepared Statements*) pour SQLi, et encodage contextuel + CSP pour XSS.