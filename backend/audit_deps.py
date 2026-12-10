"""Audit des dépendances : cherche les failles CONNUES dans les bibliothèques utilisées.

On lit un requirements.txt (Python) ou un package.json (JavaScript), puis on demande
à la base publique OSV.dev (Google / Open Source) si ces versions ont des failles.
"""
import json
import re

import requests

OSV_LOT = "https://api.osv.dev/v1/querybatch"
OSV_FAILLE = "https://api.osv.dev/v1/vulns/"
POINTS = {"critique": 25, "eleve": 15, "moyen": 8, "faible": 4, "info": 1}


def lire_dependances(texte):
    """Renvoie une liste de (écosystème, nom, version)."""
    texte = texte.strip()
    deps = []
    if texte.startswith("{"):
        data = json.loads(texte)
        for section in ("dependencies", "devDependencies"):
            for nom, version in (data.get(section) or {}).items():
                v = re.sub(r"^[\^~>=<v ]+", "", str(version)).split(" ")[0]
                if re.match(r"^\d", v):
                    deps.append(("npm", nom, v))
        return deps
    for ligne in texte.splitlines():
        ligne = ligne.split("#")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-]+)", ligne)
        if m:
            deps.append(("PyPI", m.group(1), m.group(3)))
    return deps


def gravite_depuis(faille):
    """Traduit la gravité donnée par OSV en notre échelle."""
    texte = json.dumps(faille.get("database_specific") or {}).upper()
    for mot, g in (("CRITICAL", "critique"), ("HIGH", "eleve"), ("MODERATE", "moyen"),
                   ("MEDIUM", "moyen"), ("LOW", "faible")):
        if mot in texte:
            return g
    return "moyen"


def cle_version(v):
    """Transforme "2.2.10" en (2, 2, 10) pour comparer les versions correctement."""
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def version_corrigee(faille, nom, installee):
    """La plus petite version corrigée qui est plus récente que la version installée."""
    candidates = []
    for aff in faille.get("affected", []):
        if aff.get("package", {}).get("name", "").lower() != nom.lower():
            continue
        for r in aff.get("ranges", []):
            for ev in r.get("events", []):
                if "fixed" in ev and cle_version(ev["fixed"]) > cle_version(installee):
                    candidates.append(ev["fixed"])
    return min(candidates, key=cle_version) if candidates else None


def auditer_dependances(texte):
    try:
        deps = lire_dependances(texte)
    except json.JSONDecodeError:
        raise ValueError("Le package.json n'est pas un JSON valide.")
    if not deps:
        raise ValueError("Aucune dépendance avec version exacte trouvée "
                         "(format attendu : requests==2.25.0, ou un package.json).")
    requetes = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in deps]
    try:
        rep = requests.post(OSV_LOT, json={"queries": requetes}, timeout=20)
        rep.raise_for_status()
    except requests.RequestException:
        raise ValueError("Impossible de joindre la base de failles OSV.dev (connexion internet ?).")

    constats = []
    vues = set()
    for (eco, nom, version), res in zip(deps, rep.json().get("results", [])):
        for v in res.get("vulns", [])[:8]:
            if v["id"] in vues:
                continue
            vues.add(v["id"])
            try:
                detail = requests.get(OSV_FAILLE + v["id"], timeout=10).json()
            except requests.RequestException:
                detail = {}
            if any(a in vues for a in detail.get("aliases", [])):
                continue  # même faille déjà listée sous un autre identifiant
            vues.update(detail.get("aliases", []))
            correctif = version_corrigee(detail, nom, version)
            constats.append({
                "gravite": gravite_depuis(detail),
                "titre": f"{nom} {version} : {v['id']}",
                "detail": (detail.get("summary") or detail.get("details") or "Faille connue.")[:300],
                "remede": f"Mettre à jour {nom} en version {correctif} ou plus." if correctif
                          else f"Mettre à jour {nom} vers la dernière version.",
                "lien": f"https://osv.dev/vulnerability/{v['id']}",
            })
    ordre = list(POINTS)
    constats.sort(key=lambda c: ordre.index(c["gravite"]))
    score = max(0, 100 - sum(POINTS[c["gravite"]] for c in constats))
    return {"score": score, "constats": constats, "nb_dependances": len(deps)}
