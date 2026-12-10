"""Connexion sécurisée : mot de passe + double authentification (TOTP).

- Le mot de passe n'est jamais stocké : on garde seulement son empreinte « scrypt »
  (très lente à casser), avec un sel aléatoire.
- La double authentification (2FA) utilise des codes à 6 chiffres qui changent toutes
  les 30 secondes, générés par une appli comme Google Authenticator ou Microsoft Authenticator.
- Après 5 erreurs, la connexion est bloquée 15 minutes pour cette adresse IP.
"""
import base64
import hashlib
import hmac
import io
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg

from .db import connexion, maintenant

DUREE_SESSION = 12 * 3600       # 12 heures
ESSAIS_MAX = 5
BLOCAGE = 15 * 60
_echecs = {}                    # ip -> [horodatages des échecs]


def initialiser():
    with connexion() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS utilisateur (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                nom TEXT NOT NULL, empreinte TEXT NOT NULL,
                totp_secret TEXT, totp_actif INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
                jeton TEXT PRIMARY KEY, expire REAL, ip TEXT, date TEXT
            );
        """)


# ---------- Mot de passe ----------
def hacher(mdp, sel=None):
    sel = sel or secrets.token_bytes(16)
    h = hashlib.scrypt(mdp.encode(), salt=sel, n=2 ** 14, r=8, p=1)
    return base64.b64encode(sel).decode() + "$" + base64.b64encode(h).decode()


def verifier_mdp(mdp, empreinte):
    sel_b64, _ = empreinte.split("$")
    return hmac.compare_digest(hacher(mdp, base64.b64decode(sel_b64)), empreinte)


def utilisateur():
    with connexion() as con:
        l = con.execute("SELECT * FROM utilisateur WHERE id = 1").fetchone()
    return dict(l) if l else None


def etat():
    u = utilisateur()
    return {"compte_cree": bool(u), "deux_facteurs": bool(u and u["totp_actif"]), "nom": u["nom"] if u else None}


def creer_compte(nom, mdp):
    if utilisateur():
        raise ValueError("Un compte existe déjà.")
    if len(mdp) < 10:
        raise ValueError("Le mot de passe doit faire au moins 10 caractères.")
    with connexion() as con:
        con.execute("INSERT INTO utilisateur (id, nom, empreinte) VALUES (1, ?, ?)", (nom, hacher(mdp)))


def changer_mdp(ancien, nouveau):
    u = utilisateur()
    if not verifier_mdp(ancien, u["empreinte"]):
        raise ValueError("Ancien mot de passe incorrect.")
    if len(nouveau) < 10:
        raise ValueError("Le nouveau mot de passe doit faire au moins 10 caractères.")
    with connexion() as con:
        con.execute("UPDATE utilisateur SET empreinte = ? WHERE id = 1", (hacher(nouveau),))
        con.execute("DELETE FROM sessions")


# ---------- Double authentification (TOTP) ----------
def preparer_2fa():
    """Crée un nouveau secret et renvoie le QR code à scanner (pas encore activé)."""
    u = utilisateur()
    if u["totp_actif"]:
        raise ValueError("La double authentification est déjà active.")
    secret = pyotp.random_base32()
    with connexion() as con:
        con.execute("UPDATE utilisateur SET totp_secret = ?, totp_actif = 0 WHERE id = 1", (secret,))
    lien = pyotp.TOTP(secret).provisioning_uri(name=u["nom"], issuer_name="Docteur PC SOC")
    image = qrcode.make(lien, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    sortie = io.BytesIO()
    image.save(sortie)
    return {"qr_svg": sortie.getvalue().decode(), "secret": secret}


def activer_2fa(code):
    u = utilisateur()
    if not u["totp_secret"] or not pyotp.TOTP(u["totp_secret"]).verify(code.strip(), valid_window=1):
        raise ValueError("Code incorrect. Vérifie l'heure de ton téléphone et réessaie.")
    with connexion() as con:
        con.execute("UPDATE utilisateur SET totp_actif = 1 WHERE id = 1")


# ---------- Connexion / sessions ----------
def bloque(ip):
    maintenant_s = time.time()
    _echecs[ip] = [t for t in _echecs.get(ip, []) if maintenant_s - t < BLOCAGE]
    return len(_echecs[ip]) >= ESSAIS_MAX


def connecter(nom, mdp, code, ip):
    """Renvoie un jeton de session, ou lève ValueError avec un message lisible."""
    if bloque(ip):
        raise ValueError("Trop d'essais ratés. Réessaie dans 15 minutes.")
    u = utilisateur()
    ok = bool(u) and hmac.compare_digest(nom.encode(), u["nom"].encode()) and verifier_mdp(mdp, u["empreinte"])
    if ok and u["totp_actif"]:
        ok = pyotp.TOTP(u["totp_secret"]).verify((code or "").strip(), valid_window=1)
    if not ok:
        _echecs.setdefault(ip, []).append(time.time())
        raise ValueError("Identifiant, mot de passe ou code incorrect.")
    _echecs.pop(ip, None)
    jeton = secrets.token_urlsafe(32)
    with connexion() as con:
        con.execute("DELETE FROM sessions WHERE expire < ?", (time.time(),))
        con.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)", (jeton, time.time() + DUREE_SESSION, ip, maintenant()))
    return jeton


def session_valide(jeton):
    if not jeton:
        return False
    with connexion() as con:
        l = con.execute("SELECT expire FROM sessions WHERE jeton = ?", (jeton,)).fetchone()
    return bool(l) and l["expire"] > time.time()


def deconnecter(jeton):
    with connexion() as con:
        con.execute("DELETE FROM sessions WHERE jeton = ?", (jeton,))


def nb_echecs(ip):
    return len(_echecs.get(ip, []))
