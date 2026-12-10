"""Docteur PC : le serveur (backend).

Lancer depuis le dossier du projet :
    uvicorn backend.main:app --reload
puis ouvrir http://127.0.0.1:8000 dans le navigateur.
"""
import os
from pathlib import Path

import anthropic
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db
from .audit_code import auditer_code
from .audit_deps import auditer_dependances
from .audit_site import auditer_site
from .diagnostic import diagnostic
from .mot_de_passe import analyser

# Lit le fichier .env (clé API) à la racine du projet
RACINE = Path(__file__).resolve().parent.parent
load_dotenv(RACINE / ".env")

MODELE = os.getenv("CLAUDE_MODEL", "claude-opus-5-5")

CONSIGNE = (
    "Tu es Docteur PC, un assistant de dépannage informatique et de cybersécurité "
    "défensive. Tu réponds en français, avec des phrases simples et des étapes numérotées. "
    "Tu aides à réparer, sécuriser et comprendre. Tu refuses d'aider à attaquer un système "
    "qui n'appartient pas à la personne."
)

app = FastAPI(title="Docteur PC", version="2.0")
db.initialiser()


# ---------- Modèles des données reçues ----------
class Message(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=20_000)


class DemandeChat(BaseModel):
    messages: list[Message] = Field(min_length=1, max_length=40)


class DemandeCode(BaseModel):
    code: str = Field(min_length=1, max_length=100_000)
    ia: bool = False  # True = demander aussi l'avis de Claude


class DemandeDeps(BaseModel):
    contenu: str = Field(min_length=1, max_length=200_000)


class DemandeMdp(BaseModel):
    mot_de_passe: str = Field(min_length=1, max_length=200)


class DemandeSite(BaseModel):
    url: str = Field(min_length=3, max_length=500)
    autorisation: bool  # la case « j'ai le droit d'auditer ce site »


# ---------- Appel à Claude ----------
def demander_a_claude(messages, consigne=CONSIGNE):
    if not os.getenv("ANTHROPIC_API_KEY"):
        raise HTTPException(503, "Clé API manquante : ajoute ANTHROPIC_API_KEY dans le fichier .env puis relance.")
    client = anthropic.Anthropic()
    try:
        rep = client.beta.messages.create(
            model=MODELE,
            max_tokens=16000,
            system=consigne,
            messages=messages,
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.AuthenticationError:
        raise HTTPException(401, "Clé API refusée : vérifie ANTHROPIC_API_KEY dans .env.")
    except anthropic.RateLimitError:
        raise HTTPException(429, "Trop de demandes d'un coup, réessaie dans une minute.")
    except anthropic.APIConnectionError:
        raise HTTPException(502, "Impossible de joindre Claude (connexion internet ?).")
    except anthropic.APIStatusError as e:
        raise HTTPException(502, f"Erreur de l'API Claude ({e.status_code}).")
    if rep.stop_reason == "refusal":
        return "Je ne peux pas aider sur cette demande."
    return "".join(b.text for b in rep.content if b.type == "text")


# ---------- Routes de l'API ----------
@app.get("/api/etat")
def etat():
    return {"cle_api": bool(os.getenv("ANTHROPIC_API_KEY")), "modele": MODELE, "version": app.version}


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


@app.post("/api/chat")
def chat(demande: DemandeChat):
    reponse = demander_a_claude([m.model_dump() for m in demande.messages])
    return {"reponse": reponse}


@app.post("/api/audit-code")
def audit_code(demande: DemandeCode):
    resultat = auditer_code(demande.code)
    if demande.ia:
        resultat["avis_ia"] = demander_a_claude(
            [{"role": "user", "content": f"Voici le code à relire :\n\n```\n{demande.code}\n```"}],
            consigne=CONSIGNE + " Fais une revue de sécurité du code fourni : liste les failles "
            "de la plus grave à la moins grave, avec la ligne, le risque et la correction. "
            "Reste court.",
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


@app.post("/api/mot-de-passe")
def mot_de_passe(demande: DemandeMdp):
    # Le mot de passe n'est jamais enregistré ni affiché dans les journaux
    return analyser(demande.mot_de_passe)


@app.get("/api/diagnostic")
def diagnostic_pc():
    return diagnostic()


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


# ---------- Le site (frontend) ----------
FRONT = RACINE / "frontend"
app.mount("/static", StaticFiles(directory=FRONT), name="static")


@app.get("/")
def accueil():
    return FileResponse(FRONT / "index.html")
