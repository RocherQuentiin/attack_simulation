# Fiche de Mission — Membre 4 : Module Fuzzing & Vulnérabilités Bas Niveau

## 1. Contexte et Lien avec le Cours
En lien direct avec la partie du cours sur les **attaques logicielles bas niveau** (*Buffer Overflow*, *Stack layout*, et *Format String Vulnerabilities*) ainsi que les tests réactifs (*Fuzz testing*), ton objectif est de tester la résilience de l'application face à des entrées inattendues, malformées ou excessivement longues.

## 2. Fichiers à ta charge
- `modules/fuzzer.py`

## 3. Fonctionnalités détaillées à développer

### A. Fuzzing de Débordement de Tampon (Buffer Overflow)
- Générer automatiquement des chaînes de caractères de tailles croissantes (ex: $64, 128, 256, 512, 1024, 4096, 8192$ octets, comme dans l'exemple du cours `python3 -c 'print("A" * 64)'`).
- Envoyer ces payloads dans les paramètres HTTP (`GET`/`POST`) et les en-têtes (*Headers*).
- **Détection d'anomalie :** Surveiller l'apparition d'erreurs serveur (`HTTP 500 Internal Server Error`), de messages de crash (*Segmentation fault*) ou d'une perte de connexion (Timeout), et enregistrer la **taille exacte (offset)** qui a provoqué la défaillance.

### B. Fuzzing de Chaînes de Formatage (Format String Vulnerabilities)
Implémenter les vecteurs d'attaque étudiés dans les slides sur `printf()` :
- **Test de crash :** Envoyer `%s%s%s%s%s%s%s%s` pour provoquer une lecture mémoire invalide.
- **Test de fuite mémoire (Stack leak) :** Envoyer `%x.%x.%x.%x.%x` et analyser si la réponse du serveur renvoie des adresses hexadécimales de la pile (ex: `bffff7a4`).
- **Test d'écriture mémoire :** Tester la présence de `%n` dans les entrées filtrées.

### C. Fuzzing sur Socket TCP/UDP (Cibles natives C/C++)
- Développer une fonction `fuzz_tcp_socket(host, port)` utilisant le module `socket` de Python.
- Elle permettra lors de la démonstration de cibler directement un petit programme C vulnérable compilé en local (ex: utilisant `strcpy()` ou `gets()`) et d'identifier l'offset exact du plantage.

### D. Fuzzing de caractères limites (Boundary & Encoding)
- Injecter des caractères de contrôle et limites : Null bytes (`%00`, `\x00`), retours chariot (`\r\n` pour CRLF injection), entiers négatifs (`-1`, `-2147483648`) et chaînes Unicode malformées.

## 4. Bibliothèques Python recommandées
- `requests`
- `socket` (natif Python)
- `time` (pour mesurer les temps de réponse et détecter un déni de service / DoS)