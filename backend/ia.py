"""L'intelligence artificielle de Docteur PC.

Deux possibilités, choisies dans le fichier .env avec IA_FOURNISSEUR :
- "ollama" (par défaut, GRATUIT) : un modèle qui tourne sur ton propre PC grâce à
  Ollama (https://ollama.com). Rien n'est envoyé sur internet.
- "claude" (payant, facultatif) : l'API d'Anthropic, avec ANTHROPIC_API_KEY.
"""
import os

import requests


def fournisseur():
    return os.getenv("IA_FOURNISSEUR", "ollama").lower()


def adresse_ollama():
    return os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")


def modele():
    if fournisseur() == "claude":
        return os.getenv("CLAUDE_MODEL", "claude-opus-5-5")
    return os.getenv("OLLAMA_MODEL", "qwen2.5:3b")


class ErreurIA(Exception):
    """Erreur lisible à afficher à l'utilisateur."""

    def __init__(self, message, code=503):
        super().__init__(message)
        self.code = code


def etat():
    """Indique si l'IA est prête (pour l'afficher dans la page)."""
    if fournisseur() == "claude":
        return {"fournisseur": "claude", "modele": modele(), "pret": bool(os.getenv("ANTHROPIC_API_KEY"))}
    try:
        tags = requests.get(adresse_ollama() + "/api/tags", timeout=2).json()
        noms = [m["name"] for m in tags.get("models", [])]
        pret = any(n == modele() or n.split(":")[0] == modele() for n in noms)
        return {"fournisseur": "ollama", "modele": modele(), "pret": pret, "modeles_installes": noms}
    except (requests.RequestException, ValueError):
        return {"fournisseur": "ollama", "modele": modele(), "pret": False, "modeles_installes": []}


def demander(messages, consigne):
    """Envoie la conversation à l'IA choisie et renvoie le texte de la réponse."""
    if fournisseur() == "claude":
        return _claude(messages, consigne)
    return _ollama(messages, consigne)


def _ollama(messages, consigne):
    try:
        rep = requests.post(
            adresse_ollama() + "/api/chat",
            json={"model": modele(), "stream": False,
                  "messages": [{"role": "system", "content": consigne}] + messages},
            timeout=300,
        )
    except requests.ConnectionError:
        raise ErreurIA("Ollama ne répond pas. Lance l'application Ollama (icône lama) puis réessaie.")
    except requests.Timeout:
        raise ErreurIA("L'IA locale a mis trop de temps à répondre.", 504)
    if rep.status_code == 404:
        raise ErreurIA(f"Le modèle {modele()} n'est pas installé. Dans un terminal : ollama pull {modele()}")
    if not rep.ok:
        raise ErreurIA(f"Erreur d'Ollama ({rep.status_code}).", 502)
    return rep.json().get("message", {}).get("content", "")


def _claude(messages, consigne):
    import anthropic  # importé seulement si on utilise Claude

    if not os.getenv("ANTHROPIC_API_KEY"):
        raise ErreurIA("Clé API manquante : ajoute ANTHROPIC_API_KEY dans .env, ou repasse IA_FOURNISSEUR=ollama (gratuit).")
    client = anthropic.Anthropic()
    try:
        rep = client.beta.messages.create(
            model=modele(),
            max_tokens=16000,
            system=consigne,
            messages=messages,
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.AuthenticationError:
        raise ErreurIA("Clé API refusée : vérifie ANTHROPIC_API_KEY dans .env.", 401)
    except anthropic.RateLimitError:
        raise ErreurIA("Trop de demandes d'un coup, réessaie dans une minute.", 429)
    except anthropic.APIConnectionError:
        raise ErreurIA("Impossible de joindre Claude (connexion internet ?).", 502)
    except anthropic.APIStatusError as e:
        raise ErreurIA(f"Erreur de l'API Claude ({e.status_code}).", 502)
    if rep.stop_reason == "refusal":
        return "Je ne peux pas aider sur cette demande."
    return "".join(b.text for b in rep.content if b.type == "text")
