"""Le moteur d'analyse : lance tous les capteurs et enregistre les alertes."""
import time

from .. import db
from . import endpoint, journaux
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

    nouvelles = db.ajouter_alertes(toutes)
    duree = round(time.time() - debut, 1)
    db.enregistrer_analyse(duree, nouvelles, resume)
    return {"duree": duree, "detectees": len(toutes), "nouvelles": nouvelles, "capteurs": resume}
