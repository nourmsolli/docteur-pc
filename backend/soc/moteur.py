"""Le moteur d'analyse : lance tous les capteurs et enregistre les alertes."""
import os
import time

from .. import db
from . import endpoint, journaux, reponse, reseau_local
from .renseignement import renseignement


def lancer_analyse():
    debut = time.time()
    resume, toutes = {}, []

    evenements, alertes, erreurs = journaux.collecter_et_detecter()
    resume["Journaux Windows"] = {"evenements": len(evenements), "alertes": len(alertes), "erreurs": erreurs}
    toutes += alertes

    _, alertes = endpoint.processus()
    resume["Processus"] = {"alertes": len(alertes)}
    toutes += alertes

    _, alertes, err = endpoint.reseau(renseignement)
    resume["Réseau"] = {"alertes": len(alertes), "erreurs": [err] if err else []}
    toutes += alertes

    _, alertes = endpoint.demarrage()
    resume["Démarrage"] = {"alertes": len(alertes)}
    toutes += alertes

    _, alertes = endpoint.protections()
    resume["Protections"] = {"alertes": len(alertes)}
    toutes += alertes

    try:
        appareils, alertes, infos = reseau_local.scanner()
        resume["Réseau local"] = {"alertes": len(alertes), "appareils": len(appareils),
                                  "erreurs": [infos["erreur"]] if infos.get("erreur") else []}
        toutes += alertes
    except Exception as e:  # le scan réseau ne doit pas bloquer le reste
        resume["Réseau local"] = {"alertes": 0, "erreurs": [f"scan impossible ({e.__class__.__name__})"]}

    # Réponse automatique (facultative) : bloquer les IP malveillantes contactées par le PC
    if os.getenv("AUTO_BLOQUER", "0") == "1":
        deja = {b["ip"] for b in db.ip_bloquees()}
        for a in toutes:
            if a["regle"] == "CONNEXION_MALVEILLANTE":
                ip = a["signature"].split("|")[3]
                if ip not in deja:
                    try:
                        reponse.bloquer_ip(ip)
                        deja.add(ip)
                    except ValueError:
                        pass

    nouvelles = db.ajouter_alertes(toutes)
    duree = round(time.time() - debut, 1)
    db.enregistrer_analyse(duree, nouvelles, resume)
    return {"duree": duree, "detectees": len(toutes), "nouvelles": nouvelles, "capteurs": resume}
