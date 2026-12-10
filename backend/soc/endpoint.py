"""Surveillance du poste (endpoint) : processus, connexions réseau, démarrage, protections."""
import json
import re
import os
import platform
import subprocess
from pathlib import Path

import psutil

from .regles import alerte

WINDOWS = platform.system() == "Windows"
NOMS_SYSTEME = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
                "smss.exe", "wininit.exe", "spoolsv.exe", "explorer.exe", "taskhostw.exe"}
DOSSIERS_LEGITIMES = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\")
DOSSIERS_RISQUES = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\téléchargements\\", "\\users\\public\\", "/tmp/")
OUTILS_OFFENSIFS = {"mimikatz", "nc.exe", "ncat", "netcat", "psexec", "procdump", "rubeus",
                    "lazagne", "cobaltstrike", "beacon.exe", "sharphound", "bloodhound", "chisel", "ngrok"}
PORTS_SUSPECTS = {4444: "Metasploit", 1337: "porte dérobée", 31337: "porte dérobée", 6667: "IRC (botnets)",
                  5555: "ADB / RAT", 9001: "Tor", 8333: "Bitcoin"}
PORTS_SENSIBLES = {3389: "Bureau à distance (RDP)", 445: "Partage de fichiers (SMB)", 23: "Telnet",
                   21: "FTP", 5900: "VNC", 22: "SSH", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"}


def parent_est_claude(p):
    """Les commandes PowerShell lancées par Claude Code (l'assistant) ne sont pas suspectes."""
    try:
        return any("claude" in (a.name() or "").lower() for a in p.parents())
    except psutil.Error:
        return False


def processus():
    """Liste les processus et repère les comportements suspects."""
    liste, alertes = [], []
    for p in psutil.process_iter(["pid", "name", "exe", "username", "cmdline", "memory_info", "create_time"]):
        try:
            info = p.info
            nom = (info["name"] or "").lower()
            chemin = (info["exe"] or "")
            bas = chemin.lower()
            cmd = " ".join(info["cmdline"] or [])[:400]
        except (psutil.Error, TypeError):
            continue
        drapeaux = []
        if nom in NOMS_SYSTEME and bas and not bas.startswith(DOSSIERS_LEGITIMES):
            drapeaux.append("PROCESSUS_DEGUISE")
            alertes.append(alerte("PROCESSUS_DEGUISE", f"{info['name']} hors du dossier Windows",
                                  f"Chemin : {chemin} (PID {info['pid']}).", "Poste", f"deguise|{bas}"))
        elif any(d in bas for d in DOSSIERS_RISQUES) and not re.search(r"setup|install|update|unins", nom):
            drapeaux.append("PROCESSUS_TEMP")
            alertes.append(alerte("PROCESSUS_TEMP", f"{info['name']} lancé depuis un dossier à risque",
                                  f"Chemin : {chemin} (PID {info['pid']}).", "Poste", f"temp|{bas}"))
        if any(o in nom for o in OUTILS_OFFENSIFS):
            drapeaux.append("OUTIL_OFFENSIF")
            alertes.append(alerte("OUTIL_OFFENSIF", f"Outil sensible en cours : {info['name']}",
                                  f"Chemin : {chemin or '?'} (PID {info['pid']}).", "Poste", f"outil|{nom}"))
        if "powershell" in nom and not parent_est_claude(p) and any(m in cmd.lower() for m in ("-enc", "-encodedcommand", "downloadstring", "-w hidden")):
            drapeaux.append("POWERSHELL_SUSPECT")
            alertes.append(alerte("POWERSHELL_SUSPECT", "PowerShell lancé avec des options suspectes",
                                  f"Commande : {cmd[:250]}", "Poste", f"ps|{cmd[:120]}"))
        liste.append({
            "pid": info["pid"], "nom": info["name"], "chemin": chemin, "utilisateur": info["username"] or "",
            "ram_mo": round(info["memory_info"].rss / 1024 ** 2) if info["memory_info"] else 0,
            "drapeaux": drapeaux,
        })
    liste.sort(key=lambda x: (not x["drapeaux"], -x["ram_mo"]))
    return liste, alertes


def ip_publique(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)
    except ValueError:
        return False


def reseau(renseignement=None):
    """Connexions réseau actives, avec le programme concerné."""
    noms = {}
    for p in psutil.process_iter(["pid", "name"]):
        noms[p.info["pid"]] = p.info["name"]
    liste, alertes = [], []
    try:
        connexions = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [], [], "Accès refusé : lance Docteur PC en administrateur pour voir toutes les connexions."
    for c in connexions:
        prog = noms.get(c.pid, "?")
        local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        distant_ip = c.raddr.ip if c.raddr else ""
        distant = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
        drapeaux = []
        if distant_ip and renseignement and (menace := renseignement.chercher_ip(distant_ip)):
            drapeaux.append("CONNEXION_MALVEILLANTE")
            alertes.append(alerte("CONNEXION_MALVEILLANTE", f"{prog} communique avec {distant_ip}",
                                  f"Adresse listée par {menace}. Connexion {local} → {distant}.", "Réseau", f"mal|{distant_ip}|{prog}"))
        if c.raddr and c.raddr.port in PORTS_SUSPECTS and ip_publique(distant_ip):
            drapeaux.append("PORT_SUSPECT")
            alertes.append(alerte("PORT_SUSPECT", f"{prog} → port {c.raddr.port} ({PORTS_SUSPECTS[c.raddr.port]})",
                                  f"Connexion vers {distant}.", "Réseau", f"port|{distant}|{prog}"))
        if c.status == "LISTEN" and c.laddr and c.laddr.ip in ("0.0.0.0", "::") and c.laddr.port in PORTS_SENSIBLES:
            drapeaux.append("PORT_EXPOSE")
            alertes.append(alerte("PORT_EXPOSE", f"Port {c.laddr.port} ouvert : {PORTS_SENSIBLES[c.laddr.port]}",
                                  f"Programme : {prog}.", "Réseau", f"ecoute|{c.laddr.port}"))
        liste.append({"programme": prog, "pid": c.pid, "local": local, "distant": distant,
                      "etat": c.status, "drapeaux": drapeaux})
    liste.sort(key=lambda x: (not x["drapeaux"], x["etat"] != "ESTABLISHED", x["programme"] or ""))
    return liste, alertes, None


def demarrage():
    """Programmes lancés automatiquement au démarrage (clés Run du registre + dossiers Démarrage)."""
    entrees, alertes = [], []
    if WINDOWS:
        import winreg
        cles = [(winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")]
        for racine, nom_racine in cles:
            for sous in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
                try:
                    with winreg.OpenKey(racine, sous) as k:
                        i = 0
                        while True:
                            try:
                                nom, valeur, _ = winreg.EnumValue(k, i)
                            except OSError:
                                break
                            entrees.append({"nom": nom, "commande": str(valeur), "emplacement": f"{nom_racine}\\{sous}"})
                            i += 1
                except OSError:
                    continue
        dossiers = [Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
                    Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"]
        for d in dossiers:
            if d.is_dir():
                for f in d.iterdir():
                    if f.name.lower() != "desktop.ini":
                        entrees.append({"nom": f.name, "commande": str(f), "emplacement": "Dossier Démarrage"})
    for e in entrees:
        cmd = e["commande"].lower()
        raisons = [r for r in ("\\temp\\", "\\appdata\\local\\temp", "powershell", "wscript", "cscript",
                               "mshta", "rundll32", "regsvr32", ".vbs", ".js ", "-enc", "http://", "https://") if r in cmd]
        e["drapeaux"] = ["DEMARRAGE_SUSPECT"] if raisons else []
        if raisons:
            alertes.append(alerte("DEMARRAGE_SUSPECT", f"Démarrage automatique suspect : {e['nom']}",
                                  f"Commande : {e['commande'][:250]} (indices : {', '.join(raisons)}).",
                                  "Poste", f"run|{e['nom']}|{cmd[:100]}"))
    return entrees, alertes


def _powershell_json(commande):
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", commande + " | ConvertTo-Json"],
                           capture_output=True, timeout=40)
        return json.loads(r.stdout.decode("utf-8", "ignore") or "null")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None


def protections():
    """État de l'antivirus Windows Defender et du pare-feu."""
    resultat = {"antivirus": None, "parefeu": [], "disponible": WINDOWS}
    alertes = []
    if not WINDOWS:
        return resultat, alertes
    # Autres antivirus déclarés à Windows (Centre de sécurité)
    autres = _powershell_json("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | "
                              "Select-Object displayName,productState")
    if isinstance(autres, dict):
        autres = [autres]
    # productState : le 2e octet vaut 0x10 ou 0x11 quand l'antivirus est actif
    resultat["autres_antivirus"] = [
        {"nom": a.get("displayName"), "actif": ((int(a.get("productState") or 0) >> 8) & 0x10) == 0x10}
        for a in (autres or []) if "defender" not in str(a.get("displayName", "")).lower()]
    autre_actif = any(a["actif"] for a in resultat["autres_antivirus"])
    mp = _powershell_json("Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
                          "AntivirusSignatureAge,QuickScanAge,AntivirusSignatureVersion")
    if isinstance(mp, dict):
        resultat["antivirus"] = mp
        defender_off = mp.get("RealTimeProtectionEnabled") is False or mp.get("AntivirusEnabled") is False
        if defender_off and not autre_actif:
            alertes.append(alerte("ANTIVIRUS_DESACTIVE", "Protection antivirus désactivée",
                                  "Windows Defender ne protège pas le PC en temps réel.", "Protection", "defender_off"))
        age = mp.get("AntivirusSignatureAge")
        if isinstance(age, int) and 7 < age < 65535 and not defender_off:  # 65535 = « inconnu » pour Windows
            alertes.append(alerte("SIGNATURES_ANCIENNES", f"Définitions antivirus vieilles de {age} jours",
                                  "Les nouveaux virus ne sont pas reconnus.", "Protection", "sig_age"))
    fw = _powershell_json("Get-NetFirewallProfile | Select-Object Name,Enabled")
    if isinstance(fw, dict):
        fw = [fw]
    for prof in fw or []:
        actif = prof.get("Enabled") in (True, 1)
        resultat["parefeu"].append({"profil": prof.get("Name"), "actif": actif})
        if not actif:
            alertes.append(alerte("PAREFEU_DESACTIVE", f"Pare-feu désactivé (profil {prof.get('Name')})",
                                  "Le PC accepte des connexions entrantes sans filtre.", "Protection", f"fw|{prof.get('Name')}"))
    return resultat, alertes
