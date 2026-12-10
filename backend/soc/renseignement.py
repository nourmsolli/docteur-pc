"""Renseignement sur les menaces (Threat Intelligence) avec des listes GRATUITES.

On télécharge des listes publiques d'indicateurs malveillants (IOC) :
- Feodo Tracker (abuse.ch) : serveurs de commande de botnets
- URLhaus (abuse.ch) : adresses web qui distribuent des malwares
- Emerging Threats : adresses IP compromises
- MalwareBazaar (abuse.ch) : empreintes SHA-256 de malwares récents
- OpenPhish : sites de hameçonnage (phishing)
(URLhaus et MalwareBazaar peuvent demander une clé gratuite : https://auth.abuse.ch)
Les listes sont gardées dans data/renseignement.json et mises à jour à la demande.
"""
import csv
import os
import io
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests

DOSSIER = Path(__file__).resolve().parent.parent.parent / "data"
FICHIER = DOSSIER / "renseignement.json"

SOURCES = {
    "Feodo Tracker": ("ip", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    "Emerging Threats": ("ip", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
    "URLhaus": ("url", "https://urlhaus.abuse.ch/downloads/text_online/"),
    "MalwareBazaar": ("hash", "https://bazaar.abuse.ch/export/csv/recent/"),
    "OpenPhish": ("url", "https://openphish.com/feed.txt"),
}



class Renseignement:
    def __init__(self):
        self.donnees = {"maj": None, "sources": {}}
        self.index_ip, self.index_domaine, self.index_url, self.index_hash = {}, {}, {}, {}
        self.charger()

    def charger(self):
        if FICHIER.exists():
            try:
                self.donnees = json.loads(FICHIER.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        self._indexer()

    def _indexer(self):
        self.index_ip, self.index_domaine, self.index_url, self.index_hash = {}, {}, {}, {}
        for nom, src in self.donnees.get("sources", {}).items():
            for valeur in src.get("valeurs", []):
                if src["type"] == "ip":
                    self.index_ip.setdefault(valeur, nom)
                elif src["type"] == "url":
                    self.index_url.setdefault(valeur, nom)
                    hote = urlparse(valeur).hostname
                    if hote:
                        self.index_domaine.setdefault(hote.lower(), nom)
                elif src["type"] == "hash":
                    self.index_hash.setdefault(valeur.lower(), nom)

    def mettre_a_jour(self):
        """Télécharge toutes les listes. Renvoie un résumé par source."""
        resume, erreurs = {}, {}
        cle = os.getenv("ABUSECH_AUTH_KEY", "").strip()
        for nom, (type_, url) in SOURCES.items():
            entetes = {"User-Agent": "DocteurPC-SOC/3.0"}
            if cle and "abuse.ch" in url:
                entetes["Auth-Key"] = cle  # clé gratuite : https://auth.abuse.ch
            try:
                rep = requests.get(url, timeout=30, headers=entetes)
                if rep.status_code in (401, 403) and "abuse.ch" in url:
                    erreurs[nom] = ("clé gratuite nécessaire : crée-la sur https://auth.abuse.ch puis mets "
                                    "ABUSECH_AUTH_KEY=ta_cle dans .env" if not cle else "clé abuse.ch refusée")
                    resume[nom] = {"ok": False, "erreur": erreurs[nom]}
                    continue
                rep.raise_for_status()
                valeurs = self._lire(type_, rep.text)
                self.donnees["sources"][nom] = {"type": type_, "url": url, "valeurs": valeurs,
                                                "maj": datetime.now().isoformat(timespec="seconds")}
                resume[nom] = {"ok": True, "nombre": len(valeurs)}
            except requests.RequestException as e:
                resume[nom] = {"ok": False, "erreur": e.__class__.__name__}
                erreurs[nom] = f"téléchargement impossible ({e.__class__.__name__})"
        self.donnees["erreurs"] = erreurs
        self.donnees["maj"] = datetime.now().isoformat(timespec="seconds")
        DOSSIER.mkdir(exist_ok=True)
        FICHIER.write_text(json.dumps(self.donnees), encoding="utf-8")
        self._indexer()
        return resume

    @staticmethod
    def _lire(type_, texte):
        if type_ == "hash":
            lignes = [l for l in texte.splitlines() if l and not l.startswith("#")]
            return [r[1].strip().strip('"') for r in csv.reader(io.StringIO("\n".join(lignes))) if len(r) > 1]
        valeurs = []
        for ligne in texte.splitlines():
            ligne = ligne.strip()
            if not ligne or ligne.startswith(("#", ";")):
                continue
            valeurs.append(ligne.split()[0])
        return valeurs

    def etat(self):
        return {
            "maj": self.donnees.get("maj"),
            "sources": {n: {"type": s["type"], "nombre": len(s["valeurs"]), "maj": s.get("maj"), "url": s["url"]}
                        for n, s in self.donnees.get("sources", {}).items()},
            "total": len(self.index_ip) + len(self.index_url) + len(self.index_hash),
            "erreurs": self.donnees.get("erreurs", {}),
        }

    def chercher_ip(self, ip):
        return self.index_ip.get(ip)

    def verifier(self, valeur):
        """Détecte le type d'IOC et cherche dans toutes les listes."""
        v = valeur.strip()
        resultat = {"valeur": v, "type": "inconnu", "trouve": False, "sources": [], "liens": []}
        if re.fullmatch(r"[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32}", v):
            resultat["type"] = "empreinte (hash)"
            src = self.index_hash.get(v.lower())
            resultat["liens"] = [("VirusTotal", f"https://www.virustotal.com/gui/file/{v}"),
                                 ("MalwareBazaar", f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{v}")]
        else:
            try:
                ipaddress.ip_address(v)
                resultat["type"] = "adresse IP"
                src = self.index_ip.get(v)
                resultat["liens"] = [("AbuseIPDB", f"https://www.abuseipdb.com/check/{v}"),
                                     ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{v}"),
                                     ("Shodan", f"https://www.shodan.io/host/{v}")]
            except ValueError:
                if v.startswith(("http://", "https://")):
                    resultat["type"] = "URL"
                    src = self.index_url.get(v) or self.index_domaine.get((urlparse(v).hostname or "").lower())
                    hote = urlparse(v).hostname or v
                else:
                    resultat["type"] = "nom de domaine"
                    hote = v.lower()
                    src = self.index_domaine.get(hote)
                resultat["liens"] = [("VirusTotal", f"https://www.virustotal.com/gui/domain/{hote}"),
                                     ("URLhaus", f"https://urlhaus.abuse.ch/browse.php?search={hote}")]
        if src:
            resultat["trouve"] = True
            resultat["sources"] = [src]
        resultat["liens"] = [{"nom": n, "url": u} for n, u in resultat["liens"]]
        return resultat


renseignement = Renseignement()
