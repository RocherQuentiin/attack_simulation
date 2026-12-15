"""Application cible volontairement vulnerable (cible de demonstration locale).

Une route vulnerable par type d'attaque de l'equipe. L'interrupteur
ENABLE_SECURITY (variable d'environnement ou constante ci-dessous) active les
contre-mesures : en mode securise, l'outil ne doit plus rien detecter.

Ne jamais exposer sur un reseau public.
"""

import base64
import html
import os
import sqlite3
import traceback

from flask import Flask, Response, abort, make_response, request, session

ENABLE_SECURITY = os.environ.get("ENABLE_SECURITY", "0") in ("1", "true", "True")
MAX_LOGIN_ATTEMPTS = 5
ECHO_MAX_LEN = 512
ALLOC_MAX = 10000

app = Flask(__name__)
app.secret_key = "dev-secret-key"

db = sqlite3.connect(":memory:", check_same_thread=False)

failed_attempts = {}
locked_accounts = set()

SENSITIVE_FILES = {
    "/.env": "DB_PASSWORD=super_secret_db_pwd\nSECRET_KEY=dev-secret-key\nAPI_KEY=SK-9F3K-ADMIN\n",
    "/.git/config": "[remote \"origin\"]\n\turl = git@github.com:corp/app.git\n",
    "/backup.zip": "PK (archive de sauvegarde simulee)...",
    "/phpinfo.php": "<h1>PHP Version 7.4</h1> configuration serveur exposee",
    "/server-status": "Apache Server Status: 12 requests currently being processed",
}


def init_db():
    cur = db.cursor()
    cur.executescript("""
        DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS products; DROP TABLE IF EXISTS comments;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, role TEXT, secret TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, body TEXT);
    """)
    cur.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)", [
        (1, "admin", "admin123", "admin@corp.local", "admin", "Cle API maitre : SK-9F3K-ADMIN"),
        (2, "alice", "password", "alice@corp.local", "user", "Carte : 4111 1111 1111 1111"),
        (3, "bob", "qwerty", "bob@corp.local", "user", "Dossier medical de Bob"),
        (4, "charlie", "letmein", "charlie@corp.local", "user", "Salaire : 58000 EUR"),
    ])
    cur.executemany("INSERT INTO products VALUES (?,?,?)", [
        (1, "Clavier mecanique", 89.90), (2, "Souris sans fil", 29.90),
        (3, "Ecran 27 pouces", 229.00), (4, "Casque audio", 119.00),
    ])
    cur.execute("INSERT INTO comments (author, body) VALUES ('admin', 'Bienvenue sur le forum !')")
    db.commit()


init_db()


@app.after_request
def headers(resp):
    if not ENABLE_SECURITY:
        resp.headers["Server"] = "Werkzeug/3.0 Python/3.14 (CorpApp 1.3)"
        resp.headers["X-Powered-By"] = "Flask 3.0 / CorpApp 1.3"
    else:
        resp.headers["Server"] = "server"
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp


def set_session_cookie(resp, rotate=False):
    if rotate or "session_id" not in request.cookies:
        resp.set_cookie("session_id", os.urandom(8).hex(),
                        httponly=ENABLE_SECURITY,
                        samesite="Lax" if ENABLE_SECURITY else None)
    return resp


def page(title, body):
    mode = "SECURISE" if ENABLE_SECURITY else "VULNERABLE"
    return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>{title}</title></head>
<body style="font-family:sans-serif;max-width:760px;margin:2rem auto;">
<p style="color:#888">Mode : <b>{mode}</b></p><h1>{title}</h1>{body}
<hr><p><a href="/">Accueil</a></p></body></html>"""


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = os.urandom(16).hex()
    return session["csrf_token"]


@app.route("/")
def index():
    body = """
    <ul>
      <li><a href="/login">/login</a></li>
      <li><a href="/search?q=clavier">/search?q=</a></li>
      <li><a href="/comments">/comments</a></li>
      <li><a href="/profile?id=1">/profile?id=</a></li>
      <li><a href="/download?doc=rapport.pdf">/download?doc=</a></li>
      <li><a href="/echo?input=hello">/echo?input=</a></li>
      <li><a href="/api/compute?value=10">/api/compute?value=</a></li>
      <li><a href="/api/alloc?n=100">/api/alloc?n=</a></li>
      <li><a href="/admin">/admin</a></li>
    </ul>
    <form action="/comments" method="post">
      <input type="text" name="author" placeholder="Auteur">
      <input type="text" name="body" placeholder="Commentaire">
      <button type="submit">Publier</button>
    </form>"""
    return set_session_cookie(make_response(page("Application cible", body)))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        body = f"""
        <form method="post" action="/login">
          <input type="hidden" name="csrf_token" value="{csrf_token()}">
          <p><input name="username" placeholder="Utilisateur"></p>
          <p><input name="password" type="password" placeholder="Mot de passe"></p>
          <p><button type="submit">Connexion</button></p>
        </form>"""
        return set_session_cookie(make_response(page("Connexion", body)))

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if ENABLE_SECURITY:
        if request.form.get("csrf_token", "") != session.get("csrf_token"):
            return Response("Jeton CSRF invalide.", status=403)
        if username in locked_accounts:
            return Response("Account locked.", status=429)

    cur = db.cursor()
    cur.execute("SELECT id, role FROM users WHERE username=? AND password=?", (username, password))
    row = cur.fetchone()
    if row:
        session["user_id"], session["role"] = row[0], row[1]
        failed_attempts.pop(username, None)
        resp = make_response(page("Bienvenue", f"<p>Connecte en tant que {html.escape(username)}.</p>"))
        return set_session_cookie(resp, rotate=ENABLE_SECURITY)

    if ENABLE_SECURITY:
        failed_attempts[username] = failed_attempts.get(username, 0) + 1
        if failed_attempts[username] >= MAX_LOGIN_ATTEMPTS:
            locked_accounts.add(username)
            return Response("Account locked.", status=429)
    return Response("Identifiants invalides.", status=401)


@app.route("/api/private")
def api_private():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Basic "):
        try:
            user, _, pwd = base64.b64decode(auth[6:]).decode("utf-8", "ignore").partition(":")
            cur = db.cursor()
            cur.execute("SELECT 1 FROM users WHERE username=? AND password=?", (user, pwd))
            if cur.fetchone():
                return Response(f"Acces autorise, {html.escape(user)}.")
        except Exception:
            pass
    return Response("Authentification requise.", status=401,
                    headers={"WWW-Authenticate": 'Basic realm="Zone privee"'})


@app.route("/search")
def search():
    q = request.args.get("q", "")
    if ENABLE_SECURITY:
        cur = db.cursor()
        cur.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",))
        items = "".join(f"<li>{html.escape(n)} — {p} EUR</li>" for n, p in cur.fetchall())
        return page("Recherche", f"<p>Resultats pour : {html.escape(q)}</p><ul>{items}</ul>")

    query = f"SELECT name, price FROM products WHERE name LIKE '%{q}%'"
    try:
        cur = db.cursor()
        cur.execute(query)
        items = "".join(f"<li>{n} — {p} EUR</li>" for n, p in cur.fetchall())
        return page("Recherche", f"<p>Resultats pour : {q}</p><ul>{items}</ul>")
    except sqlite3.Error as e:
        return Response(f"sqlite3.OperationalError: {e}\nRequete: {query}", status=500, mimetype="text/plain")


@app.route("/comments", methods=["GET", "POST"])
def comments():
    if request.method == "POST":
        author = request.form.get("author", "anonyme")
        body = request.form.get("body", "")
        if ENABLE_SECURITY:
            author, body = html.escape(author), html.escape(body)
        db.cursor().execute("INSERT INTO comments (author, body) VALUES (?,?)", (author, body))
        db.commit()

    cur = db.cursor()
    cur.execute("SELECT author, body FROM comments ORDER BY id")
    rendered = "".join(f"<li><b>{a}</b> : {b}</li>" for a, b in cur.fetchall())
    form = """
    <form method="post" action="/comments">
      <input type="text" name="author" placeholder="Auteur">
      <input type="text" name="body" placeholder="Votre commentaire">
      <button type="submit">Publier</button>
    </form>"""
    return page("Commentaires", f"<ul>{rendered}</ul>{form}")


@app.route("/profile")
def profile():
    target_id = request.args.get("id", "")
    if ENABLE_SECURITY:
        if "user_id" not in session:
            return Response("Authentification requise.", status=401)
        if str(session["user_id"]) != str(target_id):
            return Response("Ce profil ne vous appartient pas.", status=403)

    cur = db.cursor()
    try:
        cur.execute("SELECT username, email, role, secret FROM users WHERE id=?", (target_id,))
    except sqlite3.Error:
        return Response("id invalide.", status=400)
    row = cur.fetchone()
    if not row:
        return Response("Profil introuvable.", status=404)
    username, email, role, secret = row
    body = (f"<p>Utilisateur : {html.escape(username)}</p><p>Email : {html.escape(email)}</p>"
            f"<p>Role : {html.escape(role)}</p><p>Donnee privee : {html.escape(secret)}</p>")
    return page(f"Profil #{html.escape(str(target_id))}", body)


@app.route("/download")
def download():
    doc = request.args.get("doc", "")
    if ENABLE_SECURITY:
        if "/" in doc or "\\" in doc or ".." in doc:
            return Response("Nom de fichier invalide.", status=400)
        return Response(f"Contenu simule : {html.escape(doc)}", mimetype="text/plain")

    if "passwd" in doc and ".." in doc:
        return Response("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
                        mimetype="text/plain")
    return Response(f"Contenu simule : {doc}", mimetype="text/plain")


@app.route("/echo")
def echo():
    inp = request.args.get("input", "")
    if ENABLE_SECURITY:
        if len(inp) > ECHO_MAX_LEN:
            return Response("Entree trop longue.", status=400)
        return page("Echo", f"<p>Echo : {html.escape(inp)}</p>")

    if len(inp) > ECHO_MAX_LEN or "%n" in inp or inp.count("%s") >= 3:
        abort(500)
    if "%x" in inp:
        leaked = "bffff7a4.080484b6.00000001.b7fd7ff4.bffff8d4"
        return Response(f"Echo: {inp} -> {leaked}", mimetype="text/plain")
    return Response(f"Echo: {inp}", mimetype="text/plain")


@app.route("/api/compute")
def api_compute():
    raw = request.args.get("value")
    if ENABLE_SECURITY:
        if raw is None or not raw.lstrip("-").isdigit():
            return Response("value invalide.", status=400)
        n = int(raw)
        return Response(f"Resultat : {100 // n if n else 'indefini'}")

    try:
        return Response(f"Resultat : {100 // int(request.args['value'])}")
    except Exception:
        return Response("Traceback (most recent call last):\n" + traceback.format_exc(),
                        status=500, mimetype="text/plain")


@app.route("/api/alloc")
def api_alloc():
    try:
        n = int(request.args.get("n", "0"))
    except ValueError:
        return Response("n invalide.", status=400)
    if ENABLE_SECURITY and n > ALLOC_MAX:
        return Response(f"Taille trop grande (max {ALLOC_MAX}).", status=400)
    data = "x" * max(0, n)
    return Response(f"Alloue {len(data)} octets.", mimetype="text/plain")


@app.route("/admin")
def admin():
    if ENABLE_SECURITY and session.get("role") != "admin":
        return Response("403 Forbidden.", status=403)
    return page("Administration", "<p>Bienvenue admin. Utilisateurs, cles API, etc.</p>")


@app.route("/.env")
@app.route("/.git/config")
@app.route("/backup.zip")
@app.route("/phpinfo.php")
@app.route("/server-status")
def sensitive_files():
    if ENABLE_SECURITY:
        return Response("404 Not Found", status=404)
    return Response(SENSITIVE_FILES.get(request.path, ""), mimetype="text/plain")


@app.route("/api/xml", methods=["POST"])
def api_xml():
    raw = request.get_data(as_text=True) or ""
    if ENABLE_SECURITY:
        if "<!DOCTYPE" in raw or "<!ENTITY" in raw:
            return Response("Entites externes interdites.", status=400)
        return Response("<result>OK</result>", mimetype="application/xml")

    if "<!ENTITY" in raw and "SYSTEM" in raw and "passwd" in raw:
        return Response("<root>root:x:0:0:root:/root:/bin/bash</root>", mimetype="application/xml")
    return Response("<result>recu</result>", mimetype="application/xml")


if __name__ == "__main__":
    print(f"Cible demarree (ENABLE_SECURITY={ENABLE_SECURITY}) sur http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
