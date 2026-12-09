"""campusconnect - API volontairement vulnerable pour le TP2 (ARSI 3eme annee).

Neuf failles intentionnelles, couvrant les blocs A a I du TP2 :
  A. Brute force        : /api/auth/login, aucune limite de tentatives
  B. IDOR                : /api/profile/<id>, /api/registrations/<id>
  C. JWT                 : secret faible + alg 'none' accepte (voir auth.py)
  D. OAuth / OpenID      : mock CampusID, redirect_uri non valide, state ignore
  E. API Security        : mass assignment (role, paid) + exposition excessive
                           de donnees (password_hash renvoye par l'API)
  F. SSRF                : /api/profile/<id>/avatar-from-url, URL non validee
  H. Deserialisation     : /api/profile/import, pickle.loads() sur entree brute
  I. SSTI                : /api/events/<id>/preview, template fourni par le client

(Bloc G - GraphQL/NoSQL - est demontre uniquement sur crAPI (service
community, MongoDB + GraphQL) : campusconnect est en SQLite et n'expose
aucune API GraphQL, ce bloc n'a donc pas d'equivalent ici.)

Ne JAMAIS deployer ce code ailleurs que dans un lab isole.
"""
import base64
import pickle
import secrets
import sqlite3
import time

import jwt as pyjwt
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
)

from auth import decode_token, get_token_from_header, issue_token

DB_PATH = "campusconnect.db"

app = Flask(__name__)

# Stockage en memoire des codes d'autorisation delivres par le mock CampusID.
# code -> campusid_username
OAUTH_CODES = {}


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def current_payload():
    """Decode le JWT de la requete courante, ou None si absent/invalide."""
    token = get_token_from_header(request)
    if not token:
        return None
    try:
        return decode_token(token)
    except Exception:
        return None


def json_error(message, status):
    return jsonify({"error": message}), status


# ---------------------------------------------------------------------------
# Frontend React (fichier statique, CDN, pas de build)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    # Fichier servi tel quel (pas de render_template) : le JSX contient des
    # doubles accolades (style={{...}}) qui entreraient en conflit avec la
    # syntaxe Jinja2 {{ }} si ce fichier passait par le moteur de templates.
    return app.send_static_file("app.html")


# ---------------------------------------------------------------------------
# Bloc A : Authentification
# ---------------------------------------------------------------------------

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(force=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    email = data.get("email", "").strip()
    if not username or not password or not email:
        return json_error("username, password et email sont requis.", 400)

    from werkzeug.security import generate_password_hash
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, password_hash, email, role, bio) VALUES (?, ?, ?, 'user', '')",
            (username, generate_password_hash(password), email),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return json_error("Ce nom d'utilisateur existe deja.", 409)
    return jsonify({"message": "Compte cree."}), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    # VULNERABILITE A : Brute force. Aucun compteur, aucun verrou, aucun
    # delai, aucun CAPTCHA. Cf. shopsec (TP1) pour le meme constat.
    data = request.get_json(force=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    from werkzeug.security import check_password_hash
    if not user or not check_password_hash(user["password_hash"], password):
        return json_error("Identifiants incorrects.", 401)

    token = issue_token(user["id"], user["username"], user["role"])
    return jsonify({"token": token, "user_id": user["id"], "role": user["role"]})


# ---------------------------------------------------------------------------
# Bloc B + E : Profil (IDOR, mass assignment, exposition excessive)
# ---------------------------------------------------------------------------

@app.route("/api/profile/<int:user_id>", methods=["GET"])
def get_profile(user_id):
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    # VULNERABILITE B : IDOR. Aucune verification que user_id correspond
    # bien a payload["sub"] (l'utilisateur authentifie) : n'importe quel
    # compte connecte peut lire le profil de n'importe quel autre ID.
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return json_error("Utilisateur introuvable.", 404)

    # VULNERABILITE E : exposition excessive de donnees. password_hash et
    # campusid_username n'ont aucune raison d'etre renvoyes au client.
    return jsonify({
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "bio": user["bio"],
        "password_hash": user["password_hash"],
        "campusid_username": user["campusid_username"],
    })


@app.route("/api/profile/<int:user_id>", methods=["PUT"])
def update_profile(user_id):
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    # VULNERABILITE B (suite) : toujours aucune verification user_id == sub.
    data = request.get_json(force=True) or {}
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return json_error("Utilisateur introuvable.", 404)

    # VULNERABILITE E : mass assignment. Tous les champs du JSON recu sont
    # acceptes tels quels, y compris "role" -- un attaquant peut s'auto-
    # promouvoir admin en ajoutant simplement "role": "admin" au corps.
    allowed_passthrough = {"email", "bio", "role"}  # 'role' ne devrait jamais y figurer
    updates = {k: v for k, v in data.items() if k in allowed_passthrough}
    if updates:
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        db.execute(f"UPDATE users SET {set_clause} WHERE id = ?", (*updates.values(), user_id))
        db.commit()

    updated = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return jsonify({"id": updated["id"], "username": updated["username"], "role": updated["role"], "bio": updated["bio"]})


# ---------------------------------------------------------------------------
# Evenements et inscriptions (IDOR + mass assignment)
# ---------------------------------------------------------------------------

@app.route("/api/events", methods=["GET"])
def list_events():
    db = get_db()
    events = db.execute("SELECT * FROM events").fetchall()
    return jsonify([dict(e) for e in events])


@app.route("/api/events/<int:event_id>/register", methods=["POST"])
def register_event(event_id):
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    data = request.get_json(force=True) or {}
    # VULNERABILITE E (suite) : mass assignment sur "paid". Le client peut
    # s'inscrire en indiquant paid=true directement, sans jamais payer.
    paid = 1 if data.get("paid") else 0
    notes = data.get("notes", "")

    db = get_db()
    db.execute(
        "INSERT INTO registrations (event_id, user_id, paid, notes) VALUES (?, ?, ?, ?)",
        (event_id, payload["sub"], paid, notes),
    )
    db.commit()
    return jsonify({"message": "Inscription enregistree.", "paid": bool(paid)}), 201


@app.route("/api/registrations/<int:registration_id>", methods=["GET"])
def get_registration(registration_id):
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    # VULNERABILITE B (suite) : IDOR. Aucune verification que la reservation
    # appartient a l'utilisateur courant.
    db = get_db()
    reg = db.execute("SELECT * FROM registrations WHERE id = ?", (registration_id,)).fetchone()
    if not reg:
        return json_error("Inscription introuvable.", 404)
    return jsonify(dict(reg))


# ---------------------------------------------------------------------------
# Administration (role check base sur le JWT)
# ---------------------------------------------------------------------------

@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    payload = current_payload()
    if not payload or payload.get("role") != "admin":
        return json_error("Acces reserve aux administrateurs.", 403)
    db = get_db()
    users = db.execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify([dict(u) for u in users])


# ---------------------------------------------------------------------------
# Bloc F : SSRF (Server-Side Request Forgery)
# ---------------------------------------------------------------------------

@app.route("/api/profile/<int:user_id>/avatar-from-url", methods=["POST"])
def set_avatar_from_url(user_id):
    """Recupere une image d'avatar depuis une URL fournie par le client.

    VULNERABILITE F (SSRF) : le serveur effectue lui-meme la requete HTTP
    vers l'URL recue, sans jamais verifier le schema, l'hote ou l'adresse
    IP resolue. Un attaquant peut faire pointer cette URL vers un service
    interne normalement inaccessible depuis l'exterieur (ex. un autre
    conteneur Docker, une adresse de metadonnees cloud, ou campusconnect
    lui-meme sur un port interne) et recuperer tout ou partie de la
    reponse via le code et l'extrait renvoyes ci-dessous.
    """
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    data = request.get_json(force=True) or {}
    url = data.get("url", "")
    if not url:
        return json_error("Parametre 'url' requis.", 400)

    import requests as http_client
    try:
        resp = http_client.get(url, timeout=3)
        preview = resp.text[:300]
        return jsonify({
            "message": "Avatar recupere.",
            "source_status": resp.status_code,
            "source_preview": preview,
        })
    except Exception as exc:
        return json_error(f"Impossible de recuperer l'URL : {exc}", 502)


# ---------------------------------------------------------------------------
# Bloc H : Deserialisation non securisee
# ---------------------------------------------------------------------------

@app.route("/api/profile/<int:user_id>/export", methods=["GET"])
def export_profile(user_id):
    """Exporte une 'sauvegarde' du profil sous forme d'objet pickle encode.

    Fonctionnalite legitime en apparence (export/restauration de profil) :
    c'est justement ce type de fonctionnalite qui introduit le plus souvent
    une deserialisation non securisee en production.
    """
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return json_error("Utilisateur introuvable.", 404)

    backup = {"username": user["username"], "bio": user["bio"], "email": user["email"]}
    blob = base64.b64encode(pickle.dumps(backup)).decode()
    return jsonify({"backup": blob})


@app.route("/api/profile/import", methods=["POST"])
def import_profile():
    """Restaure un profil depuis une 'sauvegarde' fournie par le client.

    VULNERABILITE H (deserialisation non securisee) : le contenu recu est
    passe directement a pickle.loads() sans aucune verification d'origine
    ni d'integrite (pas de signature, pas de liste blanche de classes). Un
    attaquant qui forge un objet pickle malveillant (methode __reduce__)
    obtient une execution de code arbitraire des la deserialisation, avant
    meme que la donnee ne soit utilisee par l'application.
    """
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    data = request.get_json(force=True) or {}
    blob = data.get("backup", "")
    if not blob:
        return json_error("Parametre 'backup' requis.", 400)

    try:
        restored = pickle.loads(base64.b64decode(blob))
    except Exception as exc:
        return json_error(f"Sauvegarde invalide : {exc}", 400)

    return jsonify({"message": "Profil restaure.", "data": str(restored)})


# ---------------------------------------------------------------------------
# Bloc I : Logique metier et Server-Side Template Injection (SSTI)
# ---------------------------------------------------------------------------

@app.route("/api/events/<int:event_id>/preview", methods=["POST"])
def preview_event_message(event_id):
    """Previsualise un message personnalise de confirmation d'inscription.

    VULNERABILITE I (SSTI) : l'organisateur est cense fournir un gabarit
    utilisant des variables deja definies (ex. 'Bonjour {{ name }}'), mais
    le serveur traite la chaine recue comme un template Jinja2 EXECUTABLE
    via render_template_string(), au lieu de ne faire qu'y substituer des
    variables fixes. Un attaquant qui controle ce champ peut injecter une
    expression Jinja2 arbitraire (ex. {{7*7}} pour une preuve de concept,
    puis une expression d'introspection menant a une execution de code
    cote serveur).

    Faille de logique metier associee : aucune verification que
    l'appelant est bien l'organisateur de l'evenement (meme type
    d'absence de controle que le Bloc B / IDOR).
    """
    payload = current_payload()
    if not payload:
        return json_error("Authentification requise.", 401)

    data = request.get_json(force=True) or {}
    template_str = data.get("template", "")
    if not template_str:
        return json_error("Parametre 'template' requis.", 400)

    db = get_db()
    event = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if not event:
        return json_error("Evenement introuvable.", 404)

    rendered = render_template_string(template_str, name=payload["username"], event=dict(event))
    return jsonify({"rendered": rendered})


# ---------------------------------------------------------------------------
# Bloc D : mock CampusID (fournisseur d'identite tiers) + callback OAuth
# ---------------------------------------------------------------------------

@app.route("/campusid/authorize", methods=["GET", "POST"])
def campusid_authorize():
    """Simule l'ecran d'autorisation d'un fournisseur d'identite tiers."""
    client_id = request.values.get("client_id", "")
    redirect_uri = request.values.get("redirect_uri", "")
    state = request.values.get("state", "")

    db = get_db()
    accounts = db.execute("SELECT username, display_name FROM campusid_accounts").fetchall()

    if request.method == "POST":
        chosen = request.form.get("campusid_username")
        # VULNERABILITE D : redirect_uri n'est JAMAIS verifie contre une
        # liste blanche enregistree pour client_id. N'importe quelle valeur
        # est acceptee : le code d'autorisation peut etre redirige vers
        # un serveur controle par un attaquant.
        code = secrets.token_urlsafe(16)
        OAUTH_CODES[code] = chosen
        separator = "&" if "?" in redirect_uri else "?"
        return redirect(f"{redirect_uri}{separator}code={code}&state={state}")

    return render_template(
        "campusid_authorize.html",
        client_id=client_id, redirect_uri=redirect_uri, state=state, accounts=accounts,
    )


@app.route("/campusid/token", methods=["POST"])
def campusid_token():
    """Echange serveur-a-serveur : un code valide renvoie l'identite liee."""
    code = request.get_json(force=True).get("code") if request.is_json else request.form.get("code")
    username = OAUTH_CODES.pop(code, None)
    if not username:
        return json_error("Code invalide ou deja utilise.", 400)
    return jsonify({"campusid_username": username})


@app.route("/api/oauth/callback", methods=["GET"])
def oauth_callback():
    """Cote campusconnect : echange le code recu contre l'identite CampusID.

    VULNERABILITE D (suite) : aucune verification du parametre state recu
    contre une valeur generee et stockee par campusconnect avant le depart
    vers CampusID. N'importe quel code+state presente ici est accepte,
    ouvrant la voie a une fixation de session / CSRF de connexion.
    """
    import requests as http

    code = request.args.get("code")
    if not code:
        return json_error("Code manquant.", 400)

    resp = http.post("http://127.0.0.1:5002/campusid/token", json={"code": code})
    if resp.status_code != 200:
        return json_error("Echange de code echoue.", 400)
    campusid_username = resp.json()["campusid_username"]

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE campusid_username = ?", (campusid_username,)).fetchone()
    if not user:
        # Premiere connexion via CampusID : creation automatique d'un compte local
        db.execute(
            "INSERT INTO users (username, password_hash, email, role, bio, campusid_username) VALUES (?, '', ?, 'user', '', ?)",
            (campusid_username, f"{campusid_username}@campusid.example", campusid_username),
        )
        db.commit()
        user = db.execute("SELECT * FROM users WHERE campusid_username = ?", (campusid_username,)).fetchone()

    token = issue_token(user["id"], user["username"], user["role"])
    # Redirige vers le frontend avec le token en parametre (demo uniquement :
    # un vrai systeme eviterait de faire transiter un token par l'URL).
    return redirect(f"/?token={token}&user_id={user['id']}")


if __name__ == "__main__":
    app.run(debug=True, port=5002)
