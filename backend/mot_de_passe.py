"""Testeur de mot de passe.

1) On estime la solidité (longueur, variété de caractères, motifs faciles).
2) On vérifie s'il apparaît dans des fuites connues (Have I Been Pwned),
   SANS l'envoyer : on calcule son empreinte SHA-1 et on n'envoie que les
   5 premiers caractères. Le site renvoie des centaines d'empreintes qui
   commencent pareil, et on compare nous-mêmes. C'est la « k-anonymité ».
"""
import hashlib
import math
import re

import requests

COURANTS = {"password", "motdepasse", "azerty", "qwerty", "123456", "admin", "bonjour",
            "soleil", "doudou", "chouchou", "loulou", "marseille", "football", "iloveyou"}


def entropie(mdp):
    alphabet = 0
    if re.search(r"[a-z]", mdp): alphabet += 26
    if re.search(r"[A-Z]", mdp): alphabet += 26
    if re.search(r"\d", mdp): alphabet += 10
    if re.search(r"[^A-Za-z0-9]", mdp): alphabet += 33
    return len(mdp) * math.log2(alphabet) if alphabet else 0


def fuites(mdp):
    """Nombre de fois où ce mot de passe a fuité (None si le service est injoignable)."""
    empreinte = hashlib.sha1(mdp.encode("utf-8")).hexdigest().upper()  # SHA-1 imposé par l'API HIBP
    debut, fin = empreinte[:5], empreinte[5:]
    try:
        rep = requests.get(f"https://api.pwnedpasswords.com/range/{debut}", timeout=10,
                           headers={"Add-Padding": "true"})
        rep.raise_for_status()
    except requests.RequestException:
        return None
    for ligne in rep.text.splitlines():
        suffixe, _, nombre = ligne.partition(":")
        if suffixe == fin:
            return int(nombre)
    return 0


def analyser(mdp):
    conseils = []
    bits = entropie(mdp)
    if len(mdp) < 12:
        conseils.append("Utilise au moins 12 caractères (idéalement une phrase de 4-5 mots).")
    if not re.search(r"[A-Z]", mdp) or not re.search(r"[a-z]", mdp):
        conseils.append("Mélange majuscules et minuscules.")
    if not re.search(r"\d", mdp):
        conseils.append("Ajoute des chiffres.")
    if not re.search(r"[^A-Za-z0-9]", mdp):
        conseils.append("Ajoute un caractère spécial (! ? # …).")
    if re.search(r"(.)\1\1", mdp):
        conseils.append("Évite les caractères répétés (aaa, 111).")
        bits -= 10
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|azer|qwer)", mdp.lower()):
        conseils.append("Évite les suites (1234, abcd, azerty).")
        bits -= 15
    if any(m in mdp.lower() for m in COURANTS):
        conseils.append("Il contient un mot très courant : facile à deviner.")
        bits -= 20
    bits = max(0, bits)

    nb_fuites = fuites(mdp)
    if nb_fuites:
        conseils.insert(0, f"Ce mot de passe a déjà fuité {nb_fuites:,} fois : ne l'utilise plus nulle part !".replace(",", " "))

    # Temps pour le casser à 10 milliards d'essais par seconde (gros ordinateur)
    secondes = (2 ** bits) / 2 / 1e10
    if nb_fuites:
        niveau, score, temps = "Compromis", 0, "instantané (déjà dans les listes des pirates)"
    else:
        score = min(100, round(bits / 80 * 100))
        niveau = ["Très faible", "Faible", "Moyen", "Solide", "Très solide"][min(4, int(bits // 20))]
        temps = duree_lisible(secondes)
    if not conseils:
        conseils.append("Très bien ! Utilise un gestionnaire de mots de passe pour ne pas le réutiliser.")
    return {"score": score, "niveau": niveau, "temps": temps, "fuites": nb_fuites,
            "longueur": len(mdp), "conseils": conseils}


def duree_lisible(s):
    for limite, nom in ((60, "secondes"), (3600, "minutes"), (86400, "heures"),
                        (86400 * 365, "jours"), (86400 * 365 * 100, "ans")):
        if s < limite:
            diviseur = {"secondes": 1, "minutes": 60, "heures": 3600, "jours": 86400, "ans": 86400 * 365}[nom]
            return "moins d'une seconde" if s < 1 else f"environ {round(s / diviseur)} {nom}"
    return "plus de 100 ans"
