"""Docteur PC SOC : le serveur (backend).

Lancer depuis le dossier du projet :
    uvicorn backend.main:app --reload
puis ouvrir http://127.0.0.1:8000 dans le navigateur.
"""
import os
import platform
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Lit le fichier .env à la racine du projet (AVANT d'importer le reste)
RACINE = Path(__file__).resolve().parent.parent
load_dotenv(RACINE / ".env")

from . import db, ia  # noqa: E402
from .audit_code import auditer_code  # noqa: E402
from .audit_deps import auditer_dependances  # noqa: E402
from .audit_site import auditer_site  # noqa: E402
from .diagnostic import diagnostic  # noqa: E402
from .mot_de_passe import analyser  # noqa: E402
from .soc import endpoint, journaux, moteur  # noqa: E402
from .soc.regles import alerte  # noqa: E402
from .soc.renseignement import renseignement  # noqa: E402

CONSIGNE = (
    "Tu es l'assistant de Docteur PC, une plateforme SOC (centre de sécurité) et de dépannage. "
    "Tu réponds en français, avec des phrases simples et des étapes numérotées. "
    "Tu aides à défendre, réparer, sécuriser et comprendre. Tu refuses d'aider à attaquer un "
    "système qui n'appartient pas à la personne."
)
GRAVITES = "^(critique|eleve|moyen|faible|info)$"


# ---------- Analyse automatique en arrière-plan ----------
def boucle_analyse(arret, minutes):
    while not arret.wait(minutes * 60):
        try:
            moteur.lancer_analyse()
        except Exception as e:  # une analyse ratée ne doit jamais arrêter le serveur
            print("Analyse automatique : erreur", e)


@asynccontextmanager
async def cycle_de_vie(app):
    db.initialiser()
    db.initialiser_soc()
    arret = threading.Event()
    minutes = int(os.getenv("ANALYSE_AUTO_MINUTES", "30"))
    if minutes > 0:
        threading.Thread(target=boucle_analyse, args=(arret, minutes), daemon=True).start()
    yield
    arret.set()


app = FastAPI(title="Docteur PC SOC", version="3.0", lifespan=cycle_de_vie)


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


def appeler_ia(messages, consigne=CONSIGNE):
    try:
        return ia.demander(messages, consigne)
    except ia.ErreurIA as e:
        raise HTTPException(e.code, str(e))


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
FRONT = RACINE / "frontend"
app.mount("/static", StaticFiles(directory=FRONT), name="static")


@app.get("/")
def accueil():
    return FileResponse(FRONT / "index.html")
