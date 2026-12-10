"""Scan du réseau local (ton Wi-Fi / ta box) : quels appareils sont connectés ?

Méthode simple : on envoie un « ping » à chaque adresse du réseau (254 au maximum),
puis on lit la table ARP de Windows, qui associe chaque adresse IP à l'adresse
physique (MAC) de l'appareil. À n'utiliser que sur TON réseau.
"""
import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

import psutil

from .. import db
from .regles import alerte

WINDOWS = platform.system() == "Windows"

# Quelques fabricants courants (début de l'adresse MAC) pour aider à reconnaître les appareils
FABRICANTS = {
    "00:1A:11": "Google", "3C:5A:B4": "Google", "F4:F5:D8": "Google", "D8:6C:63": "Google",
    "00:17:88": "Philips Hue", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "F0:18:98": "Apple", "AC:BC:32": "Apple", "3C:22:FB": "Apple", "A4:83:E7": "Apple", "BC:D0:74": "Apple",
    "8C:85:90": "Apple", "00:1B:63": "Apple", "28:6C:07": "Xiaomi", "64:09:80": "Xiaomi", "50:EC:50": "Xiaomi",
    "00:16:6C": "Samsung", "8C:77:12": "Samsung", "F8:04:2E": "Samsung", "5C:0A:5B": "Samsung",
    "00:24:D4": "Freebox", "F4:CA:E5": "Freebox", "E4:9E:12": "Freebox", "00:07:CB": "Freebox",
    "30:7E:CB": "Orange Livebox", "A0:1B:29": "Orange Livebox", "00:1F:9F": "Bouygues Bbox", "68:A3:78": "SFR Box",
    "50:C7:BF": "TP-Link", "EC:08:6B": "TP-Link", "98:DA:C4": "TP-Link", "00:E0:4C": "Realtek",
    "18:B4:30": "Nest", "FC:A1:83": "Amazon", "44:65:0D": "Amazon", "74:C2:46": "Amazon",
    "00:04:4B": "NVIDIA", "B4:2E:99": "Gigabyte", "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "70:85:C2": "ASRock", "D4:5D:64": "ASUS", "04:D9:F5": "ASUS", "C8:7F:54": "ASUS",
    "3C:52:82": "HP", "00:21:5A": "HP", "A0:D3:C1": "HP", "54:E1:AD": "Lenovo", "8C:16:45": "Lenovo",
    "00:0D:4B": "Roku", "7C:2E:BD": "Google Chromecast", "00:09:B0": "Onkyo", "00:1D:C9": "Gainspan",
}


MAC_VIRTUELLES = ("0A:00:27", "08:00:27", "00:50:56", "00:0C:29", "00:05:69", "00:1C:14", "00:15:5D", "00:03:FF")


def interfaces():
    """Réseaux IPv4 locaux de ce PC (en ignorant les adaptateurs virtuels évidents)."""
    resultats = []
    actifs = {n for n, s in psutil.net_if_stats().items() if s.isup}
    for nom, adresses in psutil.net_if_addrs().items():
        if nom not in actifs or re.search(r"loopback|vmware|virtualbox|vethernet|hyper-v|docker|wsl|tailscale", nom, re.I):
            continue
        macs = [a.address.upper().replace("-", ":") for a in adresses if a.family == psutil.AF_LINK]
        if any(m.startswith(MAC_VIRTUELLES) for m in macs):
            continue  # carte réseau virtuelle (VirtualBox, VMware, Hyper-V)
        for a in adresses:
            if a.family == socket.AF_INET and a.netmask and not a.address.startswith(("127.", "169.254.")):
                reseau = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                if reseau.is_private:
                    resultats.append({"interface": nom, "ip": a.address, "reseau": str(reseau)})
    return resultats


def ping(ip):
    commande = ["ping", "-n", "1", "-w", "400", ip] if WINDOWS else ["ping", "-c", "1", "-W", "1", ip]
    try:
        subprocess.run(commande, capture_output=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        pass


def table_arp():
    try:
        sortie = subprocess.run(["arp", "-a"], capture_output=True, timeout=15).stdout.decode("utf-8", "ignore")
    except (OSError, subprocess.TimeoutExpired):
        return {}
    table = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})", sortie):
        mac = m.group(2).upper().replace("-", ":")
        if mac not in ("FF:FF:FF:FF:FF:FF",) and not mac.startswith("01:00:5E"):
            table[m.group(1)] = mac
    return table


def fabricant(mac):
    if int(mac[1], 16) & 2:
        return "Adresse privée (téléphone/tablette récent)"
    return FABRICANTS.get(mac[:8], "")


def nom_appareil(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def scanner():
    """Scanne les réseaux locaux. Renvoie (appareils, alertes, infos)."""
    reseaux = interfaces()
    if not reseaux:
        return [], [], {"erreur": "Aucun réseau local trouvé (es-tu connecté au Wi-Fi ?)."}
    cibles = []
    for r in reseaux:
        net = ipaddress.ip_network(r["reseau"])
        if net.prefixlen < 24:  # on limite à 254 adresses autour de ce PC
            net = ipaddress.ip_network(f"{r['ip']}/24", strict=False)
        cibles += [str(h) for h in net.hosts()]
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(ping, cibles))
    arp = table_arp()
    mes_ip = {r["ip"] for r in reseaux}
    connus = {a["mac"]: a for a in db.lister_appareils()}
    appareils, alertes = [], []
    with ThreadPoolExecutor(max_workers=16) as pool:
        noms = dict(zip(arp, pool.map(nom_appareil, arp)))
    for ip, mac in sorted(arp.items(), key=lambda x: ipaddress.ip_address(x[0])):
        if ip not in cibles and ip not in mes_ip:
            continue
        info = {"ip": ip, "mac": mac, "nom_reseau": noms.get(ip, ""), "fabricant": fabricant(mac)}
        nouveau = mac not in connus
        db.enregistrer_appareil(info)
        if nouveau and connus:  # au premier scan, on ne crie pas : tout est « nouveau »
            alertes.append(alerte("APPAREIL_INCONNU", f"Nouvel appareil sur le réseau : {ip}",
                                  f"MAC {mac} {info['fabricant']} {info['nom_reseau']}".strip(),
                                  "Réseau local", f"app|{mac}"))
        appareils.append(info)
    passerelles = [r["ip"] for r in reseaux]
    return db.lister_appareils(), alertes, {"reseaux": reseaux, "ce_pc": passerelles, "nb_trouves": len(appareils)}
