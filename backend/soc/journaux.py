"""Collecte et analyse des journaux (logs).

1) Journaux Windows : on lit les événements importants avec l'outil intégré
   « wevtutil » (connexions ratées, comptes créés, journal effacé, antivirus...).
2) Fichiers de logs que tu importes : logs de serveur web (Apache/Nginx) et SSH.
"""
import platform
import re
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

from .regles import alerte

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Journal Windows -> identifiants d'événements à surveiller
REQUETES = {
    "Security": [4625, 4720, 4728, 4732, 4756, 4740, 1102, 4698],
    "System": [7045, 104],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117, 5001],
    "Microsoft-Windows-PowerShell/Operational": [4104],
}
MOTS_POWERSHELL = ["-encodedcommand", "frombase64string", "downloadstring", "downloadfile",
                   "invoke-expression", "iex(", "iex (", "invoke-mimikatz", "net.webclient",
                   "bypass", "hidden", "invoke-webrequest"]


def lire_journal_windows(journal, ids, heures=24, maximum=300):
    """Renvoie (liste d'événements, message d'erreur éventuel)."""
    filtre = " or ".join(f"EventID={i}" for i in ids)
    requete = f"*[System[({filtre}) and TimeCreated[timediff(@SystemTime) <= {heures * 3600000}]]]"
    try:
        sortie = subprocess.run(
            ["wevtutil", "qe", journal, f"/q:{requete}", "/f:xml", f"/c:{maximum}", "/rd:true"],
            capture_output=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], f"{journal} : lecture impossible ({e.__class__.__name__})"
    if sortie.returncode != 0:
        msg = sortie.stderr.decode("utf-8", "ignore").strip() or sortie.stdout.decode("utf-8", "ignore").strip()
        if "refus" in msg.lower() or "denied" in msg.lower():
            return [], f"{journal} : accès refusé (lance Docteur PC en administrateur pour le lire)"
        return [], f"{journal} : {msg[:150] or 'indisponible'}"
    texte = sortie.stdout.decode("utf-8", "ignore")
    try:
        racine = ET.fromstring(f"<Events>{texte}</Events>")
    except ET.ParseError:
        return [], f"{journal} : format illisible"
    evenements = []
    for ev in racine.findall("e:Event", NS):
        sysn = ev.find("e:System", NS)
        donnees = {d.get("Name") or f"champ{i}": (d.text or "") for i, d in enumerate(ev.findall("e:EventData/e:Data", NS))}
        evenements.append({
            "id": int(sysn.findtext("e:EventID", "0", NS)),
            "date": sysn.find("e:TimeCreated", NS).get("SystemTime", "")[:19].replace("T", " "),
            "journal": journal,
            "donnees": donnees,
        })
    return evenements, None


def collecter_windows(heures=24):
    """Lit tous les journaux surveillés. Renvoie (événements, erreurs)."""
    tous, erreurs = [], []
    for journal, ids in REQUETES.items():
        evs, err = lire_journal_windows(journal, ids, heures)
        tous.extend(evs)
        if err:
            erreurs.append(err)
    tous.sort(key=lambda e: e["date"], reverse=True)
    return tous, erreurs


def detecter_windows(evenements):
    """Transforme les événements Windows en alertes."""
    alertes = []
    echecs = defaultdict(list)
    for ev in evenements:
        d, i = ev["donnees"], ev["id"]
        if i == 4625:
            cle = (d.get("TargetUserName", "?"), d.get("IpAddress", "-"))
            echecs[cle].append(ev["date"])
        elif i == 4720:
            alertes.append(alerte("COMPTE_CREE", f"Compte créé : {d.get('TargetUserName', '?')}",
                                  f"Par {d.get('SubjectUserName', '?')} le {ev['date']}.", "Journal Windows",
                                  f"4720|{d.get('TargetUserName')}|{ev['date']}", [ev]))
        elif i in (4728, 4732, 4756):
            groupe = d.get("TargetUserName", "?")
            if "admin" in groupe.lower():
                alertes.append(alerte("AJOUT_ADMIN", f"Ajout au groupe {groupe}",
                                      f"Membre : {d.get('MemberName') or d.get('MemberSid', '?')}, par {d.get('SubjectUserName', '?')} le {ev['date']}.",
                                      "Journal Windows", f"{i}|{d.get('MemberSid')}|{ev['date']}", [ev]))
        elif i == 4740:
            alertes.append(alerte("COMPTE_VERROUILLE", f"Compte verrouillé : {d.get('TargetUserName', '?')}",
                                  f"Le {ev['date']}.", "Journal Windows", f"4740|{d.get('TargetUserName')}|{ev['date'][:13]}", [ev]))
        elif i in (1102, 104):
            alertes.append(alerte("JOURNAL_EFFACE", "Journal d'événements effacé",
                                  f"Journal {ev['journal']} effacé le {ev['date']}.", "Journal Windows",
                                  f"{i}|{ev['date']}", [ev]))
        elif i == 7045:
            alertes.append(alerte("SERVICE_INSTALLE", f"Nouveau service : {d.get('ServiceName', '?')}",
                                  f"Programme : {d.get('ImagePath', '?')} (le {ev['date']}).", "Journal Windows",
                                  f"7045|{d.get('ServiceName')}|{d.get('ImagePath')}", [ev]))
        elif i == 4698:
            alertes.append(alerte("TACHE_PLANIFIEE", f"Tâche planifiée créée : {d.get('TaskName', '?')}",
                                  f"Par {d.get('SubjectUserName', '?')} le {ev['date']}.", "Journal Windows",
                                  f"4698|{d.get('TaskName')}", [ev]))
        elif i in (1116, 1117):
            menace = d.get("Threat Name") or d.get("champ7") or "menace"
            alertes.append(alerte("MALWARE_DETECTE", f"Antivirus : {menace}",
                                  f"Fichier : {d.get('Path', '?')} ; action : {d.get('Action Name', '?')} (le {ev['date']}).",
                                  "Windows Defender", f"{i}|{menace}|{d.get('Path')}", [ev]))
        elif i == 5001:
            alertes.append(alerte("ANTIVIRUS_DESACTIVE", "Protection en temps réel désactivée",
                                  f"Le {ev['date']}.", "Windows Defender", f"5001|{ev['date'][:13]}", [ev]))
        elif i == 4104:
            script = (d.get("ScriptBlockText") or "")
            trouves = [m for m in MOTS_POWERSHELL if m in script.lower()]
            if len(trouves) >= 2:
                alertes.append(alerte("POWERSHELL_SUSPECT", "Script PowerShell suspect",
                                      f"Indices : {', '.join(trouves)}. Extrait : {script[:200]}",
                                      "Journal PowerShell", f"4104|{hash(script[:500])}", [ev]))
    for (compte, ip), dates in echecs.items():
        if len(dates) >= 5:
            alertes.append(alerte("BRUTE_FORCE", f"{len(dates)} connexions ratées sur « {compte} »",
                                  f"Depuis {ip if ip not in ('-', '') else 'cette machine'}, entre {min(dates)} et {max(dates)}.",
                                  "Journal Windows", f"4625|{compte}|{ip}|{max(dates)[:10]}"))
    return alertes


def collecter_et_detecter():
    """Point d'entrée de l'analyse automatique."""
    if platform.system() != "Windows":
        return [], [], ["Journaux Windows : disponibles seulement sous Windows."]
    evenements, erreurs = collecter_windows()
    return evenements, detecter_windows(evenements), erreurs


# ======================= Fichiers de logs importés =======================

RE_WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]*)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
RE_SSH_ECHEC = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
RE_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")

MOTIFS_WEB = [
    ("WEB_INJECTION_SQL", re.compile(r"(union(\s|%20|\+)+select|'(\s|%20)*or(\s|%20)*'?1'?=|sleep\(|benchmark\(|information_schema|%27(\+|%20)or)", re.I)),
    ("WEB_XSS", re.compile(r"(<script|%3cscript|javascript:|onerror=|onload=|alert\()", re.I)),
    ("WEB_TRAVERSEE", re.compile(r"(\.\./|%2e%2e|/etc/passwd|win\.ini|boot\.ini)", re.I)),
    ("WEB_INJECTION_CMD", re.compile(r"(;|%3b|\|)\s*(wget|curl|bash|sh|nc|powershell)\b|\$\(|%24%28", re.I)),
    ("WEB_FICHIER_SENSIBLE", re.compile(r"/(\.env|\.git/|\.svn|wp-config\.php|config\.php\.bak|phpinfo\.php|\.htpasswd|backup\.(zip|sql|tar))", re.I)),
]
SCANNERS = ["sqlmap", "nikto", "nmap", "masscan", "zgrab", "wpscan", "gobuster", "dirbuster",
            "nuclei", "acunetix", "ffuf", "feroxbuster", "hydra"]


def analyser_fichier(texte, nom="fichier"):
    """Analyse un fichier de logs web ou SSH. Renvoie (alertes, statistiques)."""
    lignes = texte.splitlines()
    alertes = []
    par_ip = Counter()
    statuts = Counter()
    erreurs_404 = Counter()
    attaques = defaultdict(lambda: defaultdict(list))   # regle -> ip -> exemples
    scanners = defaultdict(set)
    ssh_echecs = defaultdict(list)
    ssh_ok = []
    reconnues = 0

    for ligne in lignes:
        m = RE_WEB.match(ligne)
        if m:
            reconnues += 1
            ip, _, _, chemin, statut, agent = m.groups()
            par_ip[ip] += 1
            statuts[statut] += 1
            if statut == "404":
                erreurs_404[ip] += 1
            for regle, motif in MOTIFS_WEB:
                if motif.search(chemin):
                    attaques[regle][ip].append(chemin[:150])
            for s in SCANNERS:
                if agent and s in agent.lower():
                    scanners[ip].add(s)
            continue
        m = RE_SSH_ECHEC.search(ligne)
        if m:
            reconnues += 1
            ssh_echecs[m.group(2)].append(m.group(1))
            par_ip[m.group(2)] += 1
            continue
        m = RE_SSH_OK.search(ligne)
        if m:
            reconnues += 1
            ssh_ok.append((m.group(1), m.group(2)))

    source = f"Fichier {nom}"
    for regle, ips in attaques.items():
        for ip, exemples in ips.items():
            alertes.append(alerte(regle, f"{len(exemples)} requête(s) suspecte(s) depuis {ip}",
                                  "Exemples : " + " | ".join(exemples[:3]), source, f"{regle}|{ip}", exemples[:10]))
    for ip, outils in scanners.items():
        alertes.append(alerte("WEB_SCANNER", f"Scanner {', '.join(sorted(outils))} depuis {ip}",
                              f"{par_ip[ip]} requêtes au total.", source, f"scan|{ip}"))
    for ip, n in erreurs_404.items():
        if n >= 30 and ip not in scanners:
            alertes.append(alerte("WEB_SCANNER", f"{n} pages introuvables (404) depuis {ip}",
                                  "Beaucoup d'erreurs 404 : quelqu'un cherche des pages cachées.", source, f"404|{ip}"))
    for ip, comptes in ssh_echecs.items():
        if len(comptes) >= 5:
            alertes.append(alerte("BRUTE_FORCE", f"{len(comptes)} échecs de connexion SSH depuis {ip}",
                                  f"Comptes essayés : {', '.join(sorted(set(comptes))[:8])}", source, f"ssh|{ip}"))
            reussis = [c for c, i in ssh_ok if i == ip]
            if reussis:
                alertes.append(alerte("BRUTE_FORCE_REUSSI", f"Connexion SSH RÉUSSIE après force brute depuis {ip}",
                                      f"Compte : {reussis[0]}", source, f"sshok|{ip}"))
    stats = {
        "lignes": len(lignes), "reconnues": reconnues,
        "top_ip": par_ip.most_common(10), "statuts": dict(statuts.most_common()),
        "type": "web" if statuts else ("ssh" if ssh_echecs or ssh_ok else "inconnu"),
    }
    return alertes, stats
