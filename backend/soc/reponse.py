"""Réponse aux incidents en un clic : bloquer une IP, arrêter un processus.

- Bloquer une IP = ajouter deux règles au pare-feu Windows (entrée et sortie),
  nommées « DocteurPC-Blocage-<ip> ». On peut les retirer à tout moment.
- Arrêter un processus = le fermer proprement (puis de force s'il résiste).
Ces actions demandent que Docteur PC tourne en administrateur.
Chaque action est notée dans le journal des actions.
"""
import ipaddress
import os
import platform
import subprocess

import psutil

from .. import db

WINDOWS = platform.system() == "Windows"
PROTEGES = {"system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe",
            "registry", "memory compression", "secure system", "lsaiso.exe"}


def _netsh(*args):
    r = subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True, timeout=20)
    texte = (r.stdout or r.stderr).decode("cp850", "ignore").strip()
    return r.returncode == 0, texte


def verifier_ip(ip):
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise ValueError("Adresse IP invalide.")
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        raise ValueError("Cette adresse ne peut pas être bloquée.")
    return str(a)


def bloquer_ip(ip):
    ip = verifier_ip(ip)
    if not WINDOWS:
        raise ValueError("Le blocage d'IP n'est disponible que sous Windows.")
    nom = f"DocteurPC-Blocage-{ip}"
    ok1, t1 = _netsh("add", "rule", f"name={nom}", "dir=in", "action=block", f"remoteip={ip}")
    ok2, t2 = _netsh("add", "rule", f"name={nom}", "dir=out", "action=block", f"remoteip={ip}")
    ok = ok1 and ok2
    message = "IP bloquée (entrée et sortie)." if ok else ("Échec : lance Docteur PC en administrateur. " + (t1 or t2)[:150])
    db.journaliser_action("bloquer_ip", ip, message, ok)
    if not ok:
        raise ValueError(message)
    return message


def debloquer_ip(ip):
    ip = verifier_ip(ip)
    if not WINDOWS:
        raise ValueError("Disponible seulement sous Windows.")
    ok, texte = _netsh("delete", "rule", f"name=DocteurPC-Blocage-{ip}")
    message = "IP débloquée." if ok else ("Échec : " + texte[:150])
    db.journaliser_action("debloquer_ip", ip, message, ok)
    if ok:
        db.desactiver_blocage(ip)
    else:
        raise ValueError(message)
    return message


def arreter_processus(pid):
    if pid <= 4 or pid == os.getpid():
        raise ValueError("Ce processus est protégé.")
    try:
        p = psutil.Process(pid)
        nom = p.name()
    except psutil.NoSuchProcess:
        raise ValueError("Ce processus n'existe plus.")
    except psutil.AccessDenied:
        raise ValueError("Accès refusé : lance Docteur PC en administrateur.")
    if nom.lower() in PROTEGES or os.getpid() in [x.pid for x in p.children(recursive=True)]:
        raise ValueError(f"{nom} est un processus essentiel de Windows : l'arrêter planterait le PC.")
    try:
        p.terminate()
        try:
            p.wait(timeout=5)
        except psutil.TimeoutExpired:
            p.kill()
        message, ok = f"{nom} (PID {pid}) arrêté.", True
    except psutil.AccessDenied:
        message, ok = "Accès refusé : lance Docteur PC en administrateur.", False
    except psutil.NoSuchProcess:
        message, ok = f"{nom} s'est déjà arrêté.", True
    db.journaliser_action("arreter_processus", f"{nom} (PID {pid})", message, ok)
    if not ok:
        raise ValueError(message)
    return message
