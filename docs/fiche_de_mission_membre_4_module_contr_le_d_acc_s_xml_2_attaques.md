# Fiche de Mission — Membre 4 : Contrôle d'Accès & Entités Externes (2 Attaques)

## 1. Contexte et Règles du Projet
- **Utilisation des cibles découvertes :** Ton module exploite les liens, paramètres d'URL (`?id=1`, `?file=...`) et formulaires d'upload/traitement de données extraits par le crawler (`BeautifulSoup`).
- **Règle d'or ("From Scratch" pour l'attaque) :** Aucune librairie tierce d'attaque n'est autorisée. Tu dois coder tes manipulations d'URL et tes payloads XML à la main avec les modules natifs Python (`urllib.request`, `urllib.parse`, `re`).
- **Quota individuel :** **2 attaques** distinctes issues du cours (**OWASP A01 : Broken Access Control** et **XXE Injection**).

## 2. Fichiers à ta charge
- `modules/access_xxe_attacker.py`

## 3. Tes 2 Attaques à développer (100% Python Natif)

### Attaque 1 : Broken Access Control — IDOR & Path Traversal (OWASP A01 / CWE-73)
- **Entrée depuis le Scanner :** URLs contenant des identifiants numériques (ex. `/profile?id=1`, `/order/42`) ou des noms de fichiers (ex. `/download?doc=rapport.pdf`).
- **Implémentation native :**
  - **IDOR (*Insecure Direct Object Reference*) :** Modifier automatiquement les identifiants numériques détectés (`id - 1`, `id + 1`, `0`, `1`) et comparer le contenu retourné (`HTTP 200`) pour vérifier si les données d'un autre utilisateur sont accessibles sans contrôle d'autorisation.
  - **Path Traversal :** Injecter des séquences de traversée (`../../../../etc/passwd`, `..%2f..%2f..%2fetc%2fpasswd`) dans les paramètres de fichiers détectés et rechercher la signature `root:x:0:0:`.

### Attaque 2 : XML External Entity Injection (XXE — Cours OWASP A05)
- **Entrée depuis le Scanner :** Formulaires d'upload (`.xml`, `.svg`) ou endpoints API détectés acceptant du XML.
- **Implémentation native :**
  - Forger manuellement la requête `POST` avec l'en-tête `Content-Type: application/xml` et le payload du cours :
    ```xml
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE menu [ <!ENTITY evilReference SYSTEM "file:///etc/passwd"> ]>
    <menu>&evilReference;</menu>
    ```
  - Analyser la réponse HTTP pour vérifier si le contenu du fichier local a été résolu et renvoyé par le serveur.

## 4. Données à fournir au Rapport Final
Pour chacune de tes 2 attaques, retourne :
- L'endpoint ou paramètre exploité, le payload envoyé et la preuve de l'accès non autorisé.
- Les contre-mesures du cours : vérification stricte des droits côté serveur, liste blanche de fichiers et désactivation des DTD/entités externes (`disallow-doctype-decl`).