"""Emission et verification des JWT pour campusconnect.

VULNERABILITE C (JWT) :
  - SECRET_KEY faible et devinable (brute-forcable avec hashcat -m 16500).
  - decode_token() autorise l'algorithme 'none' en plus de HS256 : un
    attaquant peut forger un token non signe et le serveur l'acceptera
    quand meme, car 'none' figure dans la liste des algorithmes acceptes.
"""
import time

import jwt

SECRET_KEY = "campus2024"  # VULNERABILITE : secret court et devinable
ACCESS_TOKEN_LIFETIME = 3600


def issue_token(user_id, username, role):
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + ACCESS_TOKEN_LIFETIME,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_token(token):
    """Retourne le payload si le token est valide, leve une exception sinon.

    VULNERABILITE C (JWT, variante realiste de 'alg: none') : le serveur
    fait confiance a l'algorithme ANNONCE DANS L'EN-TETE du token pour
    decider s'il doit verifier une signature. Un attaquant forge un token
    avec {"alg":"none"} dans l'en-tete : aucune signature n'est verifiee,
    et le payload (y compris role: admin) est accepte tel quel.
    La version correcte imposerait algorithms=["HS256"] fixe, sans jamais
    lire l'algorithme depuis le token lui-meme.
    """
    header = jwt.get_unverified_header(token)
    if header.get("alg") == "none":
        return jwt.decode(token, options={"verify_signature": False})
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])


def get_token_from_header(request):
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[len("Bearer "):]
    return None
