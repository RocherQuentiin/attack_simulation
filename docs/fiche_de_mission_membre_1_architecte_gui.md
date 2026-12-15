# Fiche de Mission — Membre 1 : Architecte Logiciel & Interface Graphique (GUI)

## 1. Contexte et Objectif
Dans le cadre du **Projet 1 (Application Automatic Attacks Simulation Tool)**, ton rôle est de concevoir l'ossature de l'application en **Python** et de développer l'interface graphique (**Simple GUI** exigée par le cahier des charges). L'outil fonctionne comme un scanner **DAST** (*Dynamic Application Security Testing*) : il attaque l'application depuis l'extérieur sans accès au code source pour détecter les vulnérabilités.

## 2. Fichiers à ta charge
- `main.py` (Point d'entrée de l'application)
- `ui/app_window.py` (Code de l'interface graphique)
- Gestion de l'architecture globale et des fusions (Pull Requests) sur le dépôt Git `attack_simulation`.

## 3. Fonctionnalités détaillées à développer

### A. Configuration des cibles et paramètres
- **Champ cible :** Permettre la saisie d'une URL de base (ex: `http://127.0.0.1:5000`) ou d'une adresse IP + Port (pour les tests bas niveau du Membre 4).
- **Sélection de fichiers :** Ajouter un sélecteur de fichiers (`filedialog`) pour charger dynamiquement des dictionnaires personnalisés (`users.txt`, `passwords.txt`) destinés au module d'authentification.
- **Navigation par onglets (`ttk.Notebook` ou `CTkTabview`) :** Séparer clairement les 3 grands axes d'attaque :
  1. *Authentification (Brute Force / Credential Stuffing)*
  2. *Vulnérabilités Web (OWASP Top 10)*
  3. *Robustesse & Mémoire (Fuzzing / Buffer Overflow)*

### B. Exécution asynchrone (Multithreading)
- **Contrainte technique :** Les requêtes réseau et les boucles de force brute bloquent l'exécution. Tu dois impérativement lancer chaque module d'attaque dans un `threading.Thread` séparé pour que la fenêtre reste fluide.
- **Contrôle de l'exécution :** Implémenter un bouton **Stop** (via un `threading.Event`) permettant d'interrompre proprement une attaque en cours, ainsi qu'une barre de progression.

### C. Visualisation des résultats en temps réel
- **Console de logs :** Zone de texte défilante affichant les requêtes envoyées et les alertes en direct.
- **Tableau récapitulatif (`Treeview`) :** Afficher les failles confirmées avec les colonnes : `Module | Vulnérabilité | Cible / Endpoint | Gravité | Preuve (Payload)`.
- **Bouton d'export :** Connecter un bouton au module du Membre 5 pour générer le rapport final.

## 4. Contrat d'interface avec l'équipe (Standards Python)
Pour que tous les modules s'intègrent sans erreur dans ton interface, impose ce format de retour standardisé à tes coéquipiers :
```python
# Chaque module doit retourner une liste de dictionnaires :
[
    {
        "module": "OWASP-SQLi",
        "vulnerability": "SQL Injection (Error-based)",
        "target": "http://127.0.0.1:5000/search",
        "severity": "HIGH",
        "detail": "Payload: ' OR 1=1 --"
    }
]
```

## 5. Bibliothèques Python recommandées
- `customtkinter` (recommandé pour un rendu moderne) ou `tkinter` (natif Python)
- `threading` (natif Python)