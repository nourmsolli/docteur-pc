"""Diagnostic du PC : regarde l'état de l'ordinateur où tourne le serveur.

Comme le serveur tourne sur TON PC, il peut lire la mémoire, le disque, etc.
On utilise la bibliothèque psutil.
"""
import platform
import time
from datetime import datetime

import psutil


def go(octets):
    return round(octets / 1024 ** 3, 1)


def diagnostic():
    alertes = []
    ram = psutil.virtual_memory()
    cpu = psutil.cpu_percent(interval=0.5)

    disques = []
    for p in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(p.mountpoint)
        except (PermissionError, OSError):
            continue
        if u.total < 1024 ** 3:  # ignore les petites partitions système
            continue
        disques.append({"nom": p.mountpoint, "total": go(u.total), "libre": go(u.free), "pourcent": u.percent})
        if u.percent > 90:
            alertes.append({"gravite": "eleve", "titre": f"Disque {p.mountpoint} presque plein ({u.percent} %)",
                            "remede": "Vide la corbeille, supprime les téléchargements inutiles, lance « Nettoyage de disque »."})

    if ram.percent > 85:
        alertes.append({"gravite": "moyen", "titre": f"Mémoire très utilisée ({ram.percent} %)",
                        "remede": "Ferme les onglets et programmes inutiles. Regarde la liste ci-dessous."})
    if cpu > 85:
        alertes.append({"gravite": "moyen", "titre": f"Processeur très occupé ({cpu} %)",
                        "remede": "Un programme tourne à fond : regarde la liste des programmes gourmands."})

    demarrage = datetime.fromtimestamp(psutil.boot_time())
    jours = (time.time() - psutil.boot_time()) / 86400
    if jours > 7:
        alertes.append({"gravite": "faible", "titre": f"PC allumé depuis {int(jours)} jours sans redémarrage",
                        "remede": "Redémarre : ça libère la mémoire et installe les mises à jour."})

    batterie = None
    try:
        b = psutil.sensors_battery()
        if b:
            batterie = {"pourcent": round(b.percent), "secteur": b.power_plugged}
    except (AttributeError, NotImplementedError):
        pass

    # Les 8 programmes qui utilisent le plus de mémoire
    procs = []
    for p in psutil.process_iter(["name", "memory_info"]):
        try:
            procs.append({"nom": p.info["name"], "ram_mo": round(p.info["memory_info"].rss / 1024 ** 2)})
        except (psutil.Error, AttributeError, TypeError):
            continue
    fusion = {}
    for p in procs:
        fusion[p["nom"]] = fusion.get(p["nom"], 0) + p["ram_mo"]
    top = sorted(({"nom": n, "ram_mo": m} for n, m in fusion.items() if n), key=lambda x: -x["ram_mo"])[:8]

    if not alertes:
        alertes.append({"gravite": "info", "titre": "Tout a l'air normal", "remede": ""})

    return {
        "systeme": f"{platform.system()} {platform.release()}",
        "machine": platform.node(),
        "processeur": {"pourcent": cpu, "coeurs": psutil.cpu_count()},
        "memoire": {"total": go(ram.total), "utilisee": go(ram.used), "pourcent": ram.percent},
        "disques": disques,
        "batterie": batterie,
        "demarrage": demarrage.strftime("%d/%m/%Y %H:%M"),
        "programmes": top,
        "alertes": alertes,
    }
