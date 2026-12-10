"""Docteur PC SOC : le serveur (backend).

Lancer depuis le dossier du projet :
    uvicorn backend.main:app --reload
puis ouvrir http://127.0.0.1:8000 dans le navigateur.
"""
import io
import os
import platform
import re
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Lit le fichier .env à la racine du projet (AVANT d'importer le reste)
RACINE = Path(__file__).resolve().parent.parent
load_dotenv(RACINE / ".env")

from . import auth, db, ia, rapport_pdf  # noqa: E402
from .audit_code import auditer_code  # noqa: E402
from .audit_deps import auditer_dependances  # noqa: E402
from .audit_site import auditer_site  # noqa: E402
from .diagnostic import diagnostic  # noqa: E402
from .mot_de_passe import analyser  # noqa: E402
from .soc import endpoint, journaux, moteur, reponse, reseau_local  # noqa: E402
from .soc.regles import alerte  # noqa: E402
from .soc.renseignement import renseignement  # noqa: E402

CONSIGNE = (
    "Tu es l'assistant de Docteur PC, une plateforme SOC (centre de sécurité) et de dépannage. "
    "Tu réponds en français, avec des phrases simples et des étapes numérotées. "
    "Tu aides à défendre, réparer, sécuriser et comprendre. Tu refuses d'aider à attaquer un "
    "système qui n'appartient pas à la personne."
)
GRAVITES = "^(critique|eleve|moyen|faible|info)$"


# ---------- Tâches automatiques en arrière-plan ----------
def boucle_automatique(arret, minutes):
    """Toutes les minutes : lance l'analyse quand c'est l'heure, et le rapport PDF chaque semaine."""
    derniere = time.time()
    while not arret.wait(60):
        try:
            if minutes > 0 and time.time() - derniere >= minutes * 60:
                derniere = time.time()
                moteur.lancer_analyse()
            if rapport_pdf.rapport_du(7):
                rapport_pdf.generer(7)
        except Exception as e:  # une erreur ne doit jamais arrêter le serveur
            print("Tâche automatique : erreur", e)


@asynccontextmanager
async def cycle_de_vie(app):
    db.initialiser()
    db.initialiser_soc()
    db.initialiser_v4()
    auth.initialiser()
    arret = threading.Event()
    minutes = int(os.getenv("ANALYSE_AUTO_MINUTES", "30"))
    threading.Thread(target=boucle_automatique, args=(arret, minutes), daemon=True).start()
    yield
    arret.set()


app = FastAPI(title="Docteur PC SOC", version="4.0", lifespan=cycle_de_vie)
FRONT = RACINE / "frontend"
COOKIE = "dpc_session"
LIBRES = {"/api/auth/etat", "/api/auth/creer", "/api/auth/connexion", "/connexion"}


def est_local(request):
    return request.client and request.client.host in ("127.0.0.1", "::1", "localhost")


# ---------- Garde d'entrée : tout est protégé par la connexion ----------
@app.middleware("http")
async def garde(request: Request, suivant):
    chemin = request.url.path
    # Accès depuis un autre appareil (téléphone…) : seulement si la double authentification est active
    if not est_local(request) and not auth.etat()["deux_facteurs"]:
        return JSONResponse({"detail": "Accès à distance refusé : active d'abord la double authentification "
                                       "sur le PC (page Paramètres)."}, status_code=403)
    # Protection CSRF : les requêtes qui modifient quelque chose doivent venir de notre page
    if chemin.startswith("/api/") and request.method != "GET" and request.headers.get("x-docteurpc") != "1":
        return JSONResponse({"detail": "Requête refusée."}, status_code=403)
    if chemin.startswith("/static/") or chemin in LIBRES or chemin.startswith("/docs") or chemin == "/openapi.json":
        if chemin.startswith("/docs") or chemin == "/openapi.json":
            if not auth.session_valide(request.cookies.get(COOKIE)):
                return JSONResponse({"detail": "Connexion requise."}, status_code=401)
        return await suivant(request)
    if not auth.session_valide(request.cookies.get(COOKIE)):
        if chemin.startswith("/api/"):
            return JSONResponse({"detail": "Connexion requise."}, status_code=401)
        return FileResponse(FRONT / "connexion.html")
    reponse_http = await suivant(request)
    reponse_http.headers["X-Frame-Options"] = "DENY"
    reponse_http.headers["X-Content-Type-Options"] = "nosniff"
    reponse_http.headers["Referrer-Policy"] = "no-referrer"
    return reponse_http


# ---------- Données reçues ----------
class Message(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=20_000)


class DemandeChat(BaseModel):
    messages: list[Message] = Field(min_length=1, max_length=40)


class DemandeCode(BaseModel):
    code: str = Field(min_length=1, max_length=100_000)
    ia: bool = False


class DemandeDeps(BaseModel):
    contenu: str = Field(min_length=1, max_length=200_000)


class DemandeMdp(BaseModel):
    mot_de_passe: str = Field(min_length=1, max_length=200)


class DemandeSite(BaseModel):
    url: str = Field(min_length=3, max_length=500)
    autorisation: bool


class DemandeStatut(BaseModel):
    ids: list[int] = Field(min_length=1)
    statut: str = Field(pattern="^(nouvelle|en_cours|resolue|faux_positif)$")


class DemandeIncident(BaseModel):
    titre: str = Field(min_length=3, max_length=200)
    gravite: str = Field(pattern=GRAVITES)
    description: str = Field(default="", max_length=5000)
    alertes: list[int] = []


class ModifIncident(BaseModel):
    statut: str | None = Field(default=None, pattern="^(ouvert|analyse|confine|clos)$")
    gravite: str | None = Field(default=None, pattern=GRAVITES)


class DemandeNote(BaseModel):
    texte: str = Field(min_length=1, max_length=5000)


class DemandeLogs(BaseModel):
    contenu: str = Field(min_length=1, max_length=20_000_000)
    nom: str = Field(default="logs", max_length=200)


class DemandeIOC(BaseModel):
    valeur: str = Field(min_length=3, max_length=2000)


class DemandeCompte(BaseModel):
    nom: str = Field(min_length=3, max_length=50)
    mot_de_passe: str = Field(min_length=10, max_length=200)


class DemandeConnexion(BaseModel):
    nom: str = Field(max_length=50)
    mot_de_passe: str = Field(max_length=200)
    code: str = Field(default="", max_length=10)


class DemandeCode2FA(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class DemandeMdpChange(BaseModel):
    ancien: str = Field(max_length=200)
    nouveau: str = Field(min_length=10, max_length=200)


class DemandeIP(BaseModel):
    ip: str = Field(min_length=3, max_length=60)


class DemandePid(BaseModel):
    pid: int


class ModifAppareil(BaseModel):
    surnom: str | None = Field(default=None, max_length=60)
    approuve: bool | None = None


def appeler_ia(messages, consigne=CONSIGNE):
    try:
        return ia.demander(messages, consigne)
    except ia.ErreurIA as e:
        raise HTTPException(e.code, str(e))


# ======================= Connexion =======================
def poser_cookie(reponse_http, request, jeton):
    reponse_http.set_cookie(COOKIE, jeton, httponly=True, samesite="strict", max_age=auth.DUREE_SESSION,
                            secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https")


@app.get("/connexion")
def page_connexion():
    return FileResponse(FRONT / "connexion.html")


@app.get("/api/auth/etat")
def auth_etat(request: Request):
    e = auth.etat()
    e["connecte"] = auth.session_valide(request.cookies.get(COOKIE))
    e["local"] = bool(est_local(request))
    return e


@app.post("/api/auth/creer")
def auth_creer(demande: DemandeCompte, request: Request, reponse_http: Response):
    if not est_local(request):
        raise HTTPException(403, "Le compte se crée uniquement depuis le PC lui-même.")
    try:
        auth.creer_compte(demande.nom, demande.mot_de_passe)
    except ValueError as e:
        raise HTTPException(400, str(e))
    poser_cookie(reponse_http, request, auth.connecter(demande.nom, demande.mot_de_passe, "", request.client.host))
    return {"ok": True}


@app.post("/api/auth/connexion")
def auth_connexion(demande: DemandeConnexion, request: Request, reponse_http: Response):
    ip = request.client.host
    try:
        jeton = auth.connecter(demande.nom, demande.mot_de_passe, demande.code, ip)
    except ValueError as e:
        if auth.nb_echecs(ip) == auth.ESSAIS_MAX:
            db.ajouter_alertes([alerte("ACCES_PLATEFORME", f"{auth.ESSAIS_MAX} connexions ratées à Docteur PC depuis {ip}",
                                       "La connexion est bloquée 15 minutes pour cette adresse.", "Docteur PC",
                                       f"login|{ip}|{time.strftime('%Y-%m-%d %H')}")])
        raise HTTPException(401, str(e))
    poser_cookie(reponse_http, request, jeton)
    return {"ok": True}


@app.post("/api/auth/deconnexion")
def auth_deconnexion(request: Request, reponse_http: Response):
    auth.deconnecter(request.cookies.get(COOKIE))
    reponse_http.delete_cookie(COOKIE)
    return {"ok": True}


@app.post("/api/auth/2fa/preparer")
def auth_2fa_preparer(request: Request):
    if not est_local(request):
        raise HTTPException(403, "La double authentification se configure depuis le PC.")
    try:
        return auth.preparer_2fa()
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/2fa/activer")
def auth_2fa_activer(demande: DemandeCode2FA):
    try:
        auth.activer_2fa(demande.code)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.post("/api/auth/mdp")
def auth_mdp(demande: DemandeMdpChange):
    try:
        auth.changer_mdp(demande.ancien, demande.nouveau)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


# ======================= Général =======================
@app.get("/api/etat")
def etat():
    return {"version": app.version, "ia": ia.etat(), "renseignement": renseignement.etat()["total"],
            "systeme": platform.system()}


@app.post("/api/chat")
def chat(demande: DemandeChat):
    return {"reponse": appeler_ia([m.model_dump() for m in demande.messages])}


# ======================= SOC =======================
@app.get("/api/soc/resume")
def soc_resume():
    return db.resume_soc()


@app.post("/api/soc/analyse")
def soc_analyse():
    return moteur.lancer_analyse()


@app.get("/api/soc/alertes")
def soc_alertes(statut: str | None = None, gravite: str | None = None):
    return db.lister_alertes(statut, gravite)


@app.post("/api/soc/alertes/statut")
def soc_alertes_statut(demande: DemandeStatut):
    db.changer_statut_alertes(demande.ids, demande.statut)
    return {"ok": True}


@app.get("/api/soc/alertes/{alerte_id}")
def soc_alerte(alerte_id: int):
    a = db.lire_alerte(alerte_id)
    if not a:
        raise HTTPException(404, "Alerte introuvable.")
    return a


@app.post("/api/soc/alertes/{alerte_id}/ia")
def soc_alerte_ia(alerte_id: int):
    a = db.lire_alerte(alerte_id)
    if not a:
        raise HTTPException(404, "Alerte introuvable.")
    texte = (f"Alerte de sécurité sur mon PC : {a['titre']}\nDétail : {a['detail']}\nSource : {a['source']}\n"
             f"Technique MITRE ATT&CK : {a['mitre']} ({a['technique']})\n\n"
             "Explique simplement : 1) ce que ça veut dire, 2) si c'est grave ou probablement normal, "
             "3) les étapes concrètes pour vérifier et réagir sous Windows.")
    return {"reponse": appeler_ia([{"role": "user", "content": texte}])}


@app.get("/api/soc/incidents")
def soc_incidents():
    return db.lister_incidents()


@app.post("/api/soc/incidents")
def soc_creer_incident(demande: DemandeIncident):
    return {"id": db.creer_incident(demande.titre, demande.gravite, demande.description, demande.alertes)}


@app.get("/api/soc/incidents/{iid}")
def soc_incident(iid: int):
    i = db.lire_incident(iid)
    if not i:
        raise HTTPException(404, "Incident introuvable.")
    return i


@app.patch("/api/soc/incidents/{iid}")
def soc_modifier_incident(iid: int, demande: ModifIncident):
    if not db.modifier_incident(iid, demande.statut, demande.gravite):
        raise HTTPException(404, "Incident introuvable.")
    return {"ok": True}


@app.post("/api/soc/incidents/{iid}/notes")
def soc_note(iid: int, demande: DemandeNote):
    if not db.lire_incident(iid):
        raise HTTPException(404, "Incident introuvable.")
    db.ajouter_note(iid, demande.texte)
    return {"ok": True}


@app.post("/api/soc/incidents/{iid}/ia")
def soc_incident_ia(iid: int):
    i = db.lire_incident(iid)
    if not i:
        raise HTTPException(404, "Incident introuvable.")
    liste = "\n".join(f"- [{a['gravite']}] {a['titre']} : {a['detail']} ({a['mitre']})" for a in i["alertes"])
    texte = (f"Incident de sécurité : {i['titre']} (gravité {i['gravite']}).\nDescription : {i['description']}\n"
             f"Alertes liées :\n{liste or 'aucune'}\n\nRédige un plan de réponse à incident court en 4 parties : "
             "Analyse, Confinement, Éradication, Rétablissement. Étapes concrètes pour Windows.")
    reponse = appeler_ia([{"role": "user", "content": texte}])
    db.ajouter_note(iid, reponse, "ia")
    return {"reponse": reponse}


@app.get("/api/soc/journaux")
def soc_journaux(heures: int = 24):
    if platform.system() != "Windows":
        return {"evenements": [], "erreurs": ["Journaux Windows : disponibles seulement sous Windows."]}
    evenements, erreurs = journaux.collecter_windows(min(max(heures, 1), 720))
    return {"evenements": evenements[:500], "erreurs": erreurs}


@app.post("/api/soc/logs")
def soc_logs(demande: DemandeLogs):
    alertes, stats = journaux.analyser_fichier(demande.contenu, demande.nom)
    stats["nouvelles"] = db.ajouter_alertes(alertes)
    stats["alertes"] = alertes
    return stats


@app.get("/api/soc/processus")
def soc_processus():
    liste, alertes = endpoint.processus()
    return {"processus": liste, "alertes": len(alertes)}


@app.get("/api/soc/reseau")
def soc_reseau():
    liste, alertes, erreur = endpoint.reseau(renseignement)
    return {"connexions": liste, "alertes": len(alertes), "erreur": erreur}


@app.get("/api/soc/demarrage")
def soc_demarrage():
    liste, alertes = endpoint.demarrage()
    return {"entrees": liste, "alertes": len(alertes)}


@app.get("/api/soc/protections")
def soc_protections():
    resultat, alertes = endpoint.protections()
    resultat["alertes"] = alertes
    return resultat


# ======================= Réseau local =======================
@app.post("/api/reseau-local/scan")
def reseau_scan():
    appareils, alertes, infos = reseau_local.scanner()
    infos["nouvelles_alertes"] = db.ajouter_alertes(alertes)
    return {"appareils": appareils, "infos": infos}


@app.get("/api/reseau-local/appareils")
def reseau_appareils():
    return {"appareils": db.lister_appareils(), "reseaux": reseau_local.interfaces()}


@app.patch("/api/reseau-local/appareils/{mac}")
def reseau_modifier(mac: str, demande: ModifAppareil):
    db.modifier_appareil(mac.upper(), demande.surnom, demande.approuve)
    return {"ok": True}


@app.delete("/api/reseau-local/appareils/{mac}")
def reseau_supprimer(mac: str):
    db.supprimer_appareil(mac.upper())
    return {"ok": True}


# ======================= Réponse en un clic =======================
def action(fonction, *args):
    try:
        return {"message": fonction(*args)}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/reponse/bloquer-ip")
def reponse_bloquer(demande: DemandeIP):
    return action(reponse.bloquer_ip, demande.ip)


@app.post("/api/reponse/debloquer-ip")
def reponse_debloquer(demande: DemandeIP):
    return action(reponse.debloquer_ip, demande.ip)


@app.post("/api/reponse/arreter")
def reponse_arreter(demande: DemandePid):
    return action(reponse.arreter_processus, demande.pid)


@app.get("/api/reponse/journal")
def reponse_journal():
    return {"actions": db.lister_actions(), "bloquees": db.ip_bloquees()}


# ======================= Rapports PDF =======================
@app.get("/api/rapports")
def rapports():
    return db.lister_rapports()


@app.post("/api/rapports")
def rapport_generer():
    return {"fichier": rapport_pdf.generer(7)}


@app.get("/api/rapports/{nom}")
def rapport_telecharger(nom: str):
    if not re.fullmatch(r"rapport-securite-[\d-]+\.pdf", nom) or not (rapport_pdf.DOSSIER / nom).is_file():
        raise HTTPException(404, "Rapport introuvable.")
    return FileResponse(rapport_pdf.DOSSIER / nom, media_type="application/pdf", filename=nom)


# ======================= Accès mobile =======================
@app.get("/api/acces")
def acces(request: Request):
    import qrcode
    import qrcode.image.svg
    port = request.url.port or 8000
    adresses = [f"http://{r['ip']}:{port}" for r in reseau_local.interfaces()]
    qr = ""
    if adresses:
        img = qrcode.make(adresses[0], image_factory=qrcode.image.svg.SvgPathImage, box_size=7, border=2)
        tampon = io.BytesIO()
        img.save(tampon)
        qr = tampon.getvalue().decode()
    ecoute = False
    for r in reseau_local.interfaces()[:1]:
        import socket
        try:
            with socket.create_connection((r["ip"], port), timeout=1):
                ecoute = True
        except OSError:
            pass
    return {"adresses": adresses, "qr_svg": qr, "deux_facteurs": auth.etat()["deux_facteurs"], "ecoute_reseau": ecoute}


# ======================= Renseignement sur les menaces =======================
@app.get("/api/ti/etat")
def ti_etat():
    return renseignement.etat()


@app.post("/api/ti/maj")
def ti_maj():
    return renseignement.mettre_a_jour()


@app.post("/api/ti/verifier")
def ti_verifier(demande: DemandeIOC):
    res = renseignement.verifier(demande.valeur)
    if res["trouve"]:
        db.ajouter_alertes([alerte("IOC_CORRESPONDANCE", f"IOC malveillant : {res['valeur'][:80]}",
                                   f"{res['type']} présent dans {', '.join(res['sources'])}.",
                                   "Renseignement", f"ioc|{res['valeur']}")])
    return res


# ======================= Audits et outils =======================
@app.get("/api/stats")
def stats():
    return db.statistiques()


@app.get("/api/historique")
def historique():
    return db.lister()


@app.get("/api/historique/{audit_id}")
def historique_detail(audit_id: int):
    audit = db.lire(audit_id)
    if not audit:
        raise HTTPException(404, "Audit introuvable.")
    return audit


@app.delete("/api/historique/{audit_id}")
def historique_supprimer(audit_id: int):
    if not db.supprimer(audit_id):
        raise HTTPException(404, "Audit introuvable.")
    return {"ok": True}


@app.post("/api/audit-code")
def audit_code(demande: DemandeCode):
    resultat = auditer_code(demande.code)
    if demande.ia:
        resultat["avis_ia"] = appeler_ia(
            [{"role": "user", "content": f"Voici le code à relire :\n\n```\n{demande.code}\n```"}],
            consigne=CONSIGNE + " Fais une revue de sécurité du code fourni : liste les failles "
            "de la plus grave à la moins grave, avec la ligne, le risque et la correction. Reste court.",
        )
    premiere = next((l.strip() for l in demande.code.splitlines() if l.strip()), "code")
    resultat["id"] = db.enregistrer("code", f"{resultat['nb_lignes']} lignes : {premiere[:60]}", resultat)
    return resultat


@app.post("/api/audit-dependances")
def audit_dependances(demande: DemandeDeps):
    try:
        resultat = auditer_dependances(demande.contenu)
    except ValueError as e:
        raise HTTPException(400, str(e))
    resultat["id"] = db.enregistrer("dependances", f"{resultat['nb_dependances']} dépendances", resultat)
    return resultat


@app.post("/api/audit-site")
def audit_site(demande: DemandeSite):
    if not demande.autorisation:
        raise HTTPException(400, "Coche la case : tu dois avoir le droit d'auditer ce site.")
    try:
        resultat = auditer_site(demande.url.strip())
    except ValueError as e:
        raise HTTPException(400, str(e))
    resultat["id"] = db.enregistrer("site", resultat["url"], resultat)
    return resultat


@app.post("/api/mot-de-passe")
def mot_de_passe(demande: DemandeMdp):
    # Le mot de passe n'est jamais enregistré ni affiché dans les journaux
    return analyser(demande.mot_de_passe)


@app.get("/api/diagnostic")
def diagnostic_pc():
    return diagnostic()


# ---------- Le site (frontend) ----------
app.mount("/static", StaticFiles(directory=FRONT), name="static")


@app.get("/")
def accueil():
    return FileResponse(FRONT / "index.html")
