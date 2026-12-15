"""
================================================================================
 Membre 5 — Application Cible de Démonstration (Banc d'essai vulnérable/sécurisé)
================================================================================
Mini-serveur web Flask VOLONTAIREMENT VULNERABLE servant de cible aux modules
d'attaque developpes par le reste de l'equipe (Membres 2, 3 et 4).

   AVERTISSEMENT : Cette application contient des failles de securite
   INTENTIONNELLES. Elle ne doit JAMAIS etre exposee sur Internet.
   Usage strictement local, pedagogique, dans le cadre du cours de securite.

------------------------------------------------------------------------------
 INTERRUPTEUR DE SECURITE
------------------------------------------------------------------------------
La variable globale ENABLE_SECURITY commande l'ensemble des contre-mesures :

    ENABLE_SECURITY = False  -> Mode VULNERABLE : l'outil doit detecter les failles
    ENABLE_SECURITY = True   -> Mode SECURISE   : les corrections du cours sont
                                actives, l'outil ne doit plus rien detecter.

On peut aussi le piloter sans editer le code via la variable d'environnement :
    ENABLE_SECURITY=1 python target_app/app.py   (mode securise)

------------------------------------------------------------------------------
 ROUTES EXPOSEES (cf. fiches de mission)
------------------------------------------------------------------------------
    GET  /                -> page d'accueil + liens
    GET  /login           -> formulaire de connexion (jeton CSRF cache)
    POST /login           -> Membre 2 : brute force / dictionnaire / lockout
    GET  /search?q=       -> Membre 3 : Injection SQL + XSS reflechi
    GET  /profile?id=     -> Membre 3 : IDOR (Broken Access Control)
    GET  /echo?input=     -> Membre 4 : Buffer Overflow + Format String
    GET  /admin           -> Membre 3 : acces non autorise
    GET  /config          -> Membre 3 : exposition de configuration
    POST /api/xml         -> Membre 3 : XXE (XML External Entities)
================================================================================
"""

import html
import os
import sqlite3

from flask import Flask, Response, abort, make_response, request, session

# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------

# Interrupteur principal. Lu depuis l'environnement si present, sinon False.
ENABLE_SECURITY = os.environ.get("ENABLE_SECURITY", "0") in ("1", "true", "True")

# Seuils utilises par les contre-mesures / simulations
MAX_LOGIN_ATTEMPTS = 5      # verrouillage de compte apres N echecs (mode securise)
ECHO_MAX_LEN = 512          # au-dela -> crash HTTP 500 (simulation buffer overflow)

app = Flask(__name__)
app.secret_key = "dev-secret-key-NON-SECURISEE-pour-demo"

# ------------------------------------------------------------------------------
# Base de donnees SQLite en memoire
# ------------------------------------------------------------------------------
# check_same_thread=False : Flask sert les requetes dans plusieurs threads, on
# partage donc une unique connexion en memoire pour toute la duree de vie du
# serveur (suffisant pour une cible de demonstration mono-utilisateur).

_db = sqlite3.connect(":memory:", check_same_thread=False)


def init_db():
    """Cree et peuple les tables de demonstration."""
    cur = _db.cursor()
    cur.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;

        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            email    TEXT,
            role     TEXT,
            secret   TEXT
        );

        CREATE TABLE products (
            id    INTEGER PRIMARY KEY,
            name  TEXT,
            price REAL
        );
        """
    )

    # Comptes de demonstration (ces identifiants doivent figurer dans les
    # wordlists du Membre 2 pour que l'attaque par dictionnaire reussisse).
    users = [
        (1, "admin", "admin123", "admin@corp.local", "admin", "Cle API maitre : SK-9F3K-ADMIN"),
        (2, "alice", "password", "alice@corp.local", "user", "Numero de carte : 4111 1111 1111 1111"),
        (3, "bob", "qwerty", "bob@corp.local", "user", "Dossier medical confidentiel de Bob"),
        (4, "charlie", "letmein", "charlie@corp.local", "user", "Salaire : 58 000 EUR"),
    ]
    cur.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)", users)

    products = [
        (1, "Clavier mecanique", 89.90),
        (2, "Souris sans fil", 29.90),
        (3, "Ecran 27 pouces", 229.00),
        (4, "Casque audio", 119.00),
    ]
    cur.executemany("INSERT INTO products VALUES (?,?,?)", products)
    _db.commit()


init_db()

# Compteur d'echecs de connexion par utilisateur (pour le verrouillage de compte)
_failed_attempts = {}
_locked_accounts = set()


# ------------------------------------------------------------------------------
# Utilitaires
# ------------------------------------------------------------------------------

def page(title, body):
    """Enveloppe HTML minimale commune a toutes les pages."""
    mode = "SECURISE" if ENABLE_SECURITY else "VULNERABLE"
    return f"""<!DOCTYPE html>
<html lang="fr">
<head><meta charset="utf-8"><title>{title}</title></head>
<body style="font-family:sans-serif;max-width:720px;margin:2rem auto;">
  <p style="color:#888">Cible de demonstration — Mode : <b>{mode}</b></p>
  <h1>{title}</h1>
  {body}
</body></html>"""


def get_csrf_token():
    """Genere (ou recupere) un jeton anti-CSRF stocke en session."""
    if "csrf_token" not in session:
        session["csrf_token"] = os.urandom(16).hex()
    return session["csrf_token"]


# ==============================================================================
# ROUTES
# ==============================================================================

@app.route("/")
def index():
    body = """
    <ul>
      <li><a href="/login">/login</a> — authentification (Membre 2)</li>
      <li><a href="/search?q=clavier">/search?q=</a> — SQLi + XSS (Membre 3)</li>
      <li><a href="/profile?id=1">/profile?id=</a> — IDOR (Membre 3)</li>
      <li><a href="/echo?input=hello">/echo?input=</a> — Buffer Overflow / Format String (Membre 4)</li>
      <li><a href="/admin">/admin</a> — acces non autorise (Membre 3)</li>
      <li><a href="/config">/config</a> — exposition config (Membre 3)</li>
    </ul>"""
    return page("Application cible", body)


# ------------------------------------------------------------------------------
# /login  — Membre 2 : Brute Force / Dictionnaire / Credential Stuffing
# ------------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        token = get_csrf_token()
        body = f"""
        <form method="post" action="/login">
          <input type="hidden" name="csrf_token" value="{token}">
          <p><input name="username" placeholder="Utilisateur"></p>
          <p><input name="password" type="password" placeholder="Mot de passe"></p>
          <p><button type="submit">Connexion</button></p>
        </form>"""
        return page("Connexion", body)

    # --- POST ---
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # ---- Mode SECURISE : verrouillage de compte + validation CSRF ----
    if ENABLE_SECURITY:
        token = request.form.get("csrf_token", "")
        if not token or token != session.get("csrf_token"):
            return Response("Jeton CSRF invalide ou manquant.", status=403)

        if username in _locked_accounts:
            # Code 429 + message explicite : detectable par le Membre 2
            return Response(
                "Account locked. Trop de tentatives, compte temporairement bloque.",
                status=429,
            )

    # ---- Verification des identifiants (requete parametree dans les 2 modes) ----
    cur = _db.cursor()
    cur.execute(
        "SELECT id, role FROM users WHERE username=? AND password=?",
        (username, password),
    )
    row = cur.fetchone()

    if row:
        # Succes : on pose un cookie de session (detectable par le Membre 2)
        session["user_id"] = row[0]
        session["role"] = row[1]
        _failed_attempts.pop(username, None)
        resp = make_response(
            page("Bienvenue", f"<p>Connexion reussie en tant que <b>{html.escape(username)}</b>.</p>")
        )
        return resp

    # Echec
    if ENABLE_SECURITY:
        _failed_attempts[username] = _failed_attempts.get(username, 0) + 1
        if _failed_attempts[username] >= MAX_LOGIN_ATTEMPTS:
            _locked_accounts.add(username)
            return Response("Account locked. Compte bloque apres 5 echecs.", status=429)

    return Response("Identifiants invalides.", status=401)


# ------------------------------------------------------------------------------
# /search  — Membre 3 : Injection SQL (error & boolean based) + XSS reflechi
# ------------------------------------------------------------------------------

@app.route("/search")
def search():
    q = request.args.get("q", "")

    if ENABLE_SECURITY:
        # CORRECTION DU COURS : requete parametree + encodage HTML de sortie
        cur = _db.cursor()
        cur.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",))
        rows = cur.fetchall()
        safe_q = html.escape(q)
        items = "".join(f"<li>{html.escape(n)} — {p} EUR</li>" for n, p in rows)
        body = f"<p>Resultats pour : {safe_q}</p><ul>{items}</ul>"
        return page("Recherche", body)

    # MODE VULNERABLE : concatenation directe (SQLi) + reflexion brute (XSS)
    query = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"
    try:
        cur = _db.cursor()
        # Injection SQL possible : le parametre n'est pas echappe
        cur.execute(query)
        rows = cur.fetchall()
        items = "".join(f"<li>{n} — {p} EUR</li>" for n, p in rows)
        # XSS reflechi : q est reinjecte sans encodage
        body = f"<p>Resultats pour : {q}</p><ul>{items}</ul>"
        return page("Recherche", body)
    except sqlite3.Error as e:
        # Fuite du message d'erreur SGBD : detectable en Error-Based SQLi
        return Response(
            f"sqlite3.OperationalError: {e}\nRequete: {query}",
            status=500,
            mimetype="text/plain",
        )


# ------------------------------------------------------------------------------
# /profile  — Membre 3 : IDOR (Insecure Direct Object Reference)
# ------------------------------------------------------------------------------

@app.route("/profile")
def profile():
    target_id = request.args.get("id", "")

    if ENABLE_SECURITY:
        # CORRECTION : il faut etre connecte ET ne consulter que son propre profil
        if "user_id" not in session:
            return Response("Acces refuse : authentification requise.", status=401)
        if str(session["user_id"]) != str(target_id):
            return Response("Acces refuse : ce profil ne vous appartient pas.", status=403)

    # MODE VULNERABLE : aucune verification de session, on lit l'id demande
    cur = _db.cursor()
    try:
        cur.execute("SELECT username, email, role, secret FROM users WHERE id=?", (target_id,))
    except sqlite3.Error:
        return Response("Parametre id invalide.", status=400)
    row = cur.fetchone()
    if not row:
        return Response("Profil introuvable.", status=404)

    username, email, role, secret = row
    body = (
        f"<p><b>Utilisateur :</b> {html.escape(username)}</p>"
        f"<p><b>Email :</b> {html.escape(email)}</p>"
        f"<p><b>Role :</b> {html.escape(role)}</p>"
        f"<p><b>Donnee privee :</b> {html.escape(secret)}</p>"
    )
    return page(f"Profil #{html.escape(str(target_id))}", body)


# ------------------------------------------------------------------------------
# /echo  — Membre 4 : Buffer Overflow + Format String
# ------------------------------------------------------------------------------

@app.route("/echo")
def echo():
    inp = request.args.get("input", "")

    if ENABLE_SECURITY:
        # CORRECTION : limitation de taille + encodage, pas de traitement de format
        if len(inp) > ECHO_MAX_LEN:
            return Response("Entree trop longue (rejetee).", status=400)
        return page("Echo", f"<p>Echo : {html.escape(inp)}</p>")

    # MODE VULNERABLE
    # 1) Simulation de debordement de tampon : crash si l'entree depasse le seuil
    if len(inp) > ECHO_MAX_LEN:
        abort(500)  # Internal Server Error -> detecte par le Membre 4 (offset)

    # 2) Simulation de faille Format String
    if "%n" in inp:
        # Tentative d'ecriture memoire -> crash
        abort(500)
    if inp.count("%s") >= 3:
        # Lecture memoire invalide repetee -> crash
        abort(500)
    if "%x" in inp:
        # Fuite de la pile : on renvoie de fausses adresses hexadecimales
        leaked = ".".join(["bffff7a4", "080484b6", "00000001", "b7fd7ff4", "bffff8d4"])
        return Response(f"Echo: {inp} -> {leaked}", mimetype="text/plain")

    return Response(f"Echo: {inp}", mimetype="text/plain")


# ------------------------------------------------------------------------------
# /admin et /config  — Membre 3 : acces non autorise / exposition de donnees
# ------------------------------------------------------------------------------

@app.route("/admin")
def admin():
    if ENABLE_SECURITY:
        if session.get("role") != "admin":
            return Response("403 Forbidden : reserve aux administrateurs.", status=403)
    # VULNERABLE : panneau d'admin accessible sans authentification
    return page("Panneau d'administration", "<p>Bienvenue admin. Liste des utilisateurs, cles API, etc.</p>")


@app.route("/config")
def config():
    if ENABLE_SECURITY:
        if session.get("role") != "admin":
            return Response("403 Forbidden.", status=403)
    # VULNERABLE : fuite de configuration sensible
    body = (
        "<pre>"
        "DB_PASSWORD=super_secret_db_pwd\n"
        "SECRET_KEY=dev-secret-key\n"
        "DEBUG=True\n"
        "</pre>"
    )
    return page("Configuration", body)


# ------------------------------------------------------------------------------
# /api/xml  — Membre 3 : XXE (XML External Entities)
# ------------------------------------------------------------------------------

@app.route("/api/xml", methods=["POST"])
def api_xml():
    raw = request.get_data(as_text=True) or ""

    if ENABLE_SECURITY:
        # CORRECTION : on refuse les entites externes (DOCTYPE/ENTITY)
        if "<!DOCTYPE" in raw or "<!ENTITY" in raw:
            return Response("Entites externes interdites.", status=400)
        return Response("<result>OK</result>", mimetype="application/xml")

    # MODE VULNERABLE : simulation de resolution d'entite externe.
    # Si le payload reference un fichier systeme via une entite SYSTEM, on
    # renvoie un faux contenu de /etc/passwd (detectable : "root:x:0:0:").
    if "<!ENTITY" in raw and "SYSTEM" in raw and "passwd" in raw:
        fake = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        return Response(f"<root>{fake}</root>", mimetype="application/xml")

    return Response("<result>recu</result>", mimetype="application/xml")


# ==============================================================================
# Point d'entree
# ==============================================================================
if __name__ == "__main__":
    mode = "SECURISE" if ENABLE_SECURITY else "VULNERABLE"
    print("=" * 60)
    print(f" Application cible demarree — Mode : {mode}")
    print(" URL : http://127.0.0.1:5000")
    print(f" (ENABLE_SECURITY={ENABLE_SECURITY})")
    print("=" * 60)
    # threaded=True : indispensable pour supporter les attaques concurrentes
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
