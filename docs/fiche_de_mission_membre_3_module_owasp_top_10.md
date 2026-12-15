# Fiche de Mission — Membre 3 : Module OWASP Top 10 (Injections & Contrôle d'Accès)

## 1. Contexte et Lien avec le Cours
Ton module couvre les vulnérabilités Web majeures détaillées dans les slides du cours :
- **OWASP A05 : Injection** (SQLi, XSS, XXE)
- **OWASP A01 : Broken Access Control** (IDOR, accès non autorisé)

L'outil doit automatiser l'injection de charges utiles (*payloads*) dans les paramètres d'URL (`GET`) et les formulaires (`POST`) pour détecter l'absence de validation ou d'encodage des entrées.

## 2. Fichiers à ta charge
- `modules/owasp_scanner.py`

## 3. Fonctionnalités détaillées à développer

### A. Détection d'Injections SQL (SQLi - CWE-89)
Implémenter deux méthodes de détection vues en cours :
1. **Error-Based SQLi :** Injecter des caractères syntaxiques (`'`, `"`, `' OR '1'='1`, `' UNION SELECT NULL--`) et analyser la réponse HTTP à la recherche de fuites d'erreurs SGBD (`sqlite3.OperationalError`, `SQL syntax`, `mysql_fetch`, `ORA-`).
2. **Boolean-Based SQLi :** Comparer la longueur (en octets) de la réponse HTTP entre une condition vraie (`' AND 1=1--`) et une condition fausse (`' AND 1=2--`). Une différence significative prouve que la requête SQL est altérée.

### B. Détection de Cross-Site Scripting (XSS Réfléchi - CWE-79)
- Envoyer des payloads contenant des balises exécutables (`<script>alert('XSS')</script>`, `"><img src=x onerror=alert(1)>`).
- Vérifier dans le corps de la réponse HTML si le payload est **réfléchi tel quel** sans encodage des caractères spéciaux (`<`, `>`, `"`). Si oui, signaler l'absence d'échappement contextuel (*Output Encoding*).

### C. Broken Access Control & IDOR (A01)
- **IDOR (*Insecure Direct Object Reference*) :** Si une URL contient un identifiant numérique (ex: `/profile?id=1`), tester automatiquement l'accès aux identifiants adjacents (`id=2`, `id=3`, `id=0`) sans changer de session et vérifier si des données privées sont retournées (`HTTP 200`).
- **Path Traversal / Fichiers sensibles :** Tester l'accès direct à des routes restreintes (`/admin`, `/config`, `../../../../etc/passwd`).

### D. Bonus Cours : XML External Entities (XXE)
- Sur les endpoints acceptant du `Content-Type: application/xml`, envoyer le payload exact présenté dans le cours :
  ```xml
  <?xml version="1.0" encoding="UTF-8"?>
  <!DOCTYPE test [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
  <root>&xxe;</root>
  ```
- Vérifier si le contenu du fichier système (`root:x:0:0:`) apparaît dans la réponse.

## 4. Bibliothèques Python recommandées
- `requests`
- `urllib.parse` (natif Python, pour manipuler proprement les paramètres d'URL)