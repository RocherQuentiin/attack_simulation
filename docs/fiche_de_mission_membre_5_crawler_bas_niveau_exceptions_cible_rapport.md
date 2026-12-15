# Fiche de Mission — Membre 5 : Crawler de Reconnaissance, 2 Attaques Bas Niveau, Cible & Rapport Final

## 1. Contexte et Règles du Projet
- **Règle d'or ("Reconnaissance autorisée / Attaques From Scratch") :**
  - Tu as le droit d'utiliser des librairies standards de parsing (`beautifulsoup4`, `requests`) pour le **moteur de reconnaissance/crawling** chargé d'explorer les pages et d'extraire les formulaires et paramètres pour toute l'équipe.
  - En revanche, tes **2 attaques** doivent être codées **100% à la main** avec les modules natifs Python (`socket`, `urllib.request`, `threading`, `time`).
- **Livrable final :** Génération automatique du **rapport complet d'audit** à la fin des attaques.

## 2. Fichiers à ta charge
- `utils/crawler.py` (Scanner de découverte de pages, formulaires et paramètres pour l'équipe)
- `modules/lowlevel_exception_attacker.py` (Tes 2 attaques dédiées)
- `utils/reporter.py` (Générateur du rapport final d'attaques)
- `target_app/app.py` (Application cible vulnérable pour valider les 10 attaques de l'équipe)

## 3. Moteur de Reconnaissance (`utils/crawler.py` — avec BeautifulSoup)
Développer une classe `WebCrawler` qui parcourt l'URL cible avant le lancement des attaques et retourne un dictionnaire structuré pour les 5 membres :
- **`pages` :** Liste des URLs internes découvertes (balises `<a href="...">`).
- **`forms` :** Liste des formulaires extraits (`<form>`) avec leur `action`, `method` (`GET`/`POST`), et tous leurs champs `<input>` (`name`, `type`, `value`).
- **`url_params` :** Liste des URLs comportant des paramètres (`?q=...`, `?id=...`).

## 4. Tes 2 Attaques à développer (100% Python Natif)

### Attaque 1 : Buffer Overflow & Format String Attack (Cours "Attacks on Software Applications")
- **Entrée depuis le Scanner :** Tous les champs texte des formulaires (`<input type="text">`) et paramètres d'URL découverts.
- **Implémentation native :**
  - **Stack Overflow Fuzzing :** Envoyer par incréments (64, 128, 256, 512, 1024, 4096 octets) des chaînes `"A" * N` sur les champs découverts (et via `socket.socket` TCP brut) pour détecter l'offset provoquant une erreur `500` ou une coupure de connexion (*Segmentation fault*).
  - **Format String Vulnerability :** Envoyer `%x.%x.%x.%x.%x` et `%s%s%s%s` pour détecter une fuite d'adresses mémoire de la pile ou un crash.

### Attaque 2 : Mishandling of Exceptional Conditions & Resource Exhaustion (OWASP A10:2025)
- **Entrée depuis le Scanner :** Formulaires d'upload et endpoints identifiés lors du crawl.
- **Implémentation native :**
  - Soumettre des conditions limites codées à la main (paramètres manquants, types invalides, caractères nuls `\x00`, rafales concurrentes via `threading`) pour détecter les fuites de traces d'exceptions (*Stack Traces*) ou l'épuisement des ressources (ralentissement / erreur `503`).

## 5. Livrable Obligatoire : Le Rapport Final des Attaques (`utils/reporter.py`)
À la fin de l'exécution des attaques, générer un **rapport complet** (en **HTML** stylisé et **JSON**) contenant :
1. **Cartographie de la cible :** Nombre de pages, formulaires et paramètres découverts par le crawler.
2. **Synthèse des 10 attaques :** Résultats globaux par gravité (*Critical, High, Medium, Low*).
3. **Détail par vulnérabilité & Remédiation :** Preuve technique (*payload*), catégorie OWASP/CWE et contre-mesures du cours.