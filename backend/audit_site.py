"""Audit PASSIF d'un site web.

« Passif » veut dire : on regarde le site comme un simple visiteur.
On fait une seule visite de la page d'accueil (plus la version http:// pour voir
la redirection) et on lit ce que le serveur renvoie. Aucune attaque, aucun scan
de ports, aucun test d'injection.
"""
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlparse

import dns.resolver
import requests
import urllib3

# On se reconnecte sans vérification seulement pour lire un site au certificat cassé
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "DocteurPC-audit-passif/1.0"
DELAI = 10  # secondes

# En-têtes de sécurité attendus : nom -> (gravité si absent, explication, remède)
ENTETES = {
    "strict-transport-security": (
        "moyen",
        "Le navigateur n'est pas obligé d'utiliser HTTPS à chaque visite.",
        "Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "content-security-policy": (
        "moyen",
        "Aucune règle ne limite les scripts autorisés : une faille XSS serait plus grave.",
        "Ajouter une Content-Security-Policy, par exemple : default-src 'self'",
    ),
    "x-frame-options": (
        "faible",
        "Le site peut être affiché dans une iframe d'un autre site (clickjacking).",
        "Ajouter : X-Frame-Options: DENY (ou frame-ancestors dans la CSP)",
    ),
    "x-content-type-options": (
        "faible",
        "Le navigateur peut « deviner » le type d'un fichier, ce qui ouvre des abus.",
        "Ajouter : X-Content-Type-Options: nosniff",
    ),
    "referrer-policy": (
        "info",
        "L'adresse complète des pages peut fuiter vers les autres sites.",
        "Ajouter : Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "permissions-policy": (
        "info",
        "Rien ne limite l'accès à la caméra, au micro, à la position, etc.",
        "Ajouter une Permissions-Policy, par exemple : camera=(), microphone=()",
    ),
}

POINTS = {"critique": 25, "eleve": 15, "moyen": 8, "faible": 4, "info": 1}


def constat(gravite, titre, detail, remede="", categorie="Général"):
    return {"gravite": gravite, "titre": titre, "detail": detail, "remede": remede, "categorie": categorie}


def verifier_adresse_publique(hote):
    """Refuse les adresses internes (box, réseau local...) par prudence."""
    try:
        infos = socket.getaddrinfo(hote, None)
    except socket.gaierror:
        raise ValueError(f"Le nom « {hote} » n'existe pas (vérifie l'orthographe).")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("Cette adresse est interne (réseau local) : audit refusé.")


class LecteurHTML(HTMLParser):
    """Lit le HTML pour trouver les ressources http:// et les formulaires."""

    def __init__(self):
        super().__init__()
        self.ressources_http = []
        self.formulaires_http = []
        self.generateur = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for cle in ("src", "href"):
            val = a.get(cle) or ""
            if val.startswith("http://") and tag in ("script", "img", "iframe", "link"):
                self.ressources_http.append(val)
        if tag == "form" and (a.get("action") or "").startswith("http://"):
            self.formulaires_http.append(a["action"])
        if tag == "meta" and (a.get("name") or "").lower() == "generator":
            self.generateur = a.get("content") or ""


def infos_tls(hote):
    """Renvoie (date de fin du certificat, version TLS, émetteur)."""
    ctx = ssl.create_default_context()
    with socket.create_connection((hote, 443), timeout=DELAI) as sock:
        with ctx.wrap_socket(sock, server_hostname=hote) as tls:
            cert = tls.getpeercert()
            version = tls.version()
    fin = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    emetteur = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "?")
    return fin, version, emetteur


def enregistrements_txt(nom):
    try:
        return [b"".join(r.strings).decode(errors="ignore") for r in dns.resolver.resolve(nom, "TXT", lifetime=DELAI)]
    except Exception:  # domaine sans enregistrement, DNS injoignable...
        return []


def verifier_dns(hote):
    """Protection des e-mails du domaine contre l'usurpation (SPF, DMARC)."""
    domaine = hote[4:] if hote.startswith("www.") else hote
    resultats = []
    spf = [t for t in enregistrements_txt(domaine) if t.lower().startswith("v=spf1")]
    if not spf:
        resultats.append(constat("moyen", "Pas d'enregistrement SPF",
                                 "N'importe qui peut envoyer des e-mails en se faisant passer pour ce domaine.",
                                 f"Ajouter un TXT sur {domaine} : v=spf1 include:<ton fournisseur mail> -all", "DNS"))
    elif spf[0].rstrip().endswith("+all"):
        resultats.append(constat("eleve", "SPF trop permissif (+all)", spf[0],
                                 "Terminer le SPF par -all ou ~all.", "DNS"))
    dmarc = [t for t in enregistrements_txt("_dmarc." + domaine) if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        resultats.append(constat("moyen", "Pas d'enregistrement DMARC",
                                 "Les faux e-mails à ton nom ne sont pas bloqués par les messageries.",
                                 f"Ajouter un TXT sur _dmarc.{domaine} : v=DMARC1; p=quarantine; rua=mailto:...", "DNS"))
    elif "p=none" in dmarc[0].replace(" ", "").lower():
        resultats.append(constat("faible", "DMARC en mode observation (p=none)",
                                 "Les faux e-mails sont signalés mais pas bloqués.",
                                 "Passer à p=quarantine puis p=reject.", "DNS"))
    if not resultats:
        resultats.append(constat("info", "SPF et DMARC présents", "Le domaine est protégé contre l'usurpation d'e-mails.", "", "DNS"))
    return resultats


def auditer_site(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    hote = urlparse(url).hostname
    if not hote:
        raise ValueError("Adresse invalide.")
    verifier_adresse_publique(hote)

    constats = []
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT

    # 1) Visite de la page (en suivant les redirections)
    try:
        rep = session.get(url, timeout=DELAI, allow_redirects=True)
    except requests.exceptions.SSLError:
        constats.append(constat("critique", "Certificat HTTPS invalide",
                                "Le navigateur afficherait une alerte de sécurité.",
                                "Installer un certificat valide (Let's Encrypt est gratuit).", "HTTPS"))
        rep = session.get(url, timeout=DELAI, verify=False)
    except requests.exceptions.RequestException as e:
        raise ValueError(f"Impossible de joindre le site : {e.__class__.__name__}")

    url_finale = rep.url
    entetes = {k.lower(): v for k, v in rep.headers.items()}

    # 2) HTTPS
    if not url_finale.startswith("https://"):
        constats.append(constat("eleve", "Le site n'utilise pas HTTPS",
                                "Les échanges (mots de passe compris) circulent en clair.",
                                "Activer HTTPS et rediriger tout le trafic http:// vers https://.", "HTTPS"))
    else:
        try:
            r_http = session.get(f"http://{hote}", timeout=DELAI, allow_redirects=False)
            cible = r_http.headers.get("location", "")
            if r_http.status_code not in (301, 302, 307, 308) or not cible.startswith("https://"):
                constats.append(constat("moyen", "Pas de redirection http -> https",
                                        "Un visiteur qui tape http:// reste sur la version non chiffrée.",
                                        "Rediriger http:// vers https:// (code 301).", "HTTPS"))
        except requests.exceptions.RequestException:
            pass  # le port 80 fermé, c'est très bien
        try:
            fin, version, emetteur = infos_tls(hote)
            jours = (fin - datetime.now(timezone.utc)).days
            if jours < 15:
                constats.append(constat("eleve", f"Certificat qui expire dans {jours} jours",
                                        f"Date de fin : {fin:%d/%m/%Y}.",
                                        "Renouveler le certificat (ou activer le renouvellement automatique).", "HTTPS"))
            else:
                constats.append(constat("info", "Certificat HTTPS valide",
                                        f"Émis par {emetteur}, valable encore {jours} jours (jusqu'au {fin:%d/%m/%Y}).", "", "HTTPS"))
            if version in ("TLSv1", "TLSv1.1"):
                constats.append(constat("eleve", f"Protocole ancien : {version}",
                                        "Cette version de TLS est obsolète et vulnérable.",
                                        "Autoriser seulement TLS 1.2 et 1.3.", "HTTPS"))
            else:
                constats.append(constat("info", f"Protocole {version}", "Version de chiffrement moderne.", "", "HTTPS"))
        except (OSError, ssl.SSLError, ValueError, KeyError):
            pass

    # 3) En-têtes de sécurité
    for nom, (gravite, detail, remede) in ENTETES.items():
        if nom not in entetes:
            constats.append(constat(gravite, f"En-tête absent : {nom}", detail, remede, "En-têtes"))

    csp = entetes.get("content-security-policy", "")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        constats.append(constat("faible", "CSP affaiblie (unsafe-inline / unsafe-eval)",
                                "La politique autorise les scripts en ligne : elle protège moins contre le XSS.",
                                "Remplacer unsafe-inline par des nonces ou des hash.", "En-têtes"))
    hsts = entetes.get("strict-transport-security", "")
    if hsts:
        try:
            age = int(hsts.lower().split("max-age=")[1].split(";")[0].strip())
            if age < 15552000:
                constats.append(constat("faible", f"HSTS trop court ({age // 86400} jours)",
                                        "La protection HTTPS forcée dure peu de temps.",
                                        "Mettre max-age=31536000 (1 an).", "En-têtes"))
        except (IndexError, ValueError):
            pass

    # Fichier security.txt : une adresse pour signaler une faille (standard RFC 9116)
    try:
        r_sec = session.get(f"https://{hote}/.well-known/security.txt", timeout=DELAI)
        a_sec = r_sec.status_code == 200 and "contact:" in r_sec.text.lower()
    except requests.exceptions.RequestException:
        a_sec = False
    if not a_sec:
        constats.append(constat("info", "Pas de fichier security.txt",
                                "Un chercheur qui trouve une faille ne sait pas à qui la signaler.",
                                "Créer /.well-known/security.txt avec une ligne Contact: mailto:...", "Général"))

    constats.extend(verifier_dns(hote))

    # 4) Fuites d'informations techniques
    for nom in ("server", "x-powered-by", "x-aspnet-version"):
        val = entetes.get(nom, "")
        if any(c.isdigit() for c in val):
            constats.append(constat("faible", f"Version révélée ({nom}: {val})",
                                    "Un attaquant sait quelle version chercher dans les failles connues.",
                                    f"Masquer le numéro de version dans l'en-tête {nom}.", "Fuites d'infos"))

    # 5) Cookies
    for cookie in rep.cookies:
        manques = []
        if not cookie.secure:
            manques.append("Secure")
        if not cookie.has_nonstandard_attr("HttpOnly") and not cookie.has_nonstandard_attr("httponly"):
            manques.append("HttpOnly")
        if not (cookie.get_nonstandard_attr("SameSite") or cookie.get_nonstandard_attr("samesite")):
            manques.append("SameSite")
        if manques:
            constats.append(constat("moyen" if "Secure" in manques else "faible",
                                    f"Cookie « {cookie.name} » mal protégé",
                                    "Options manquantes : " + ", ".join(manques) + ".",
                                    "Ajouter Secure; HttpOnly; SameSite=Lax au cookie.", "Cookies"))

    # 6) Contenu de la page
    if "text/html" in entetes.get("content-type", ""):
        lecteur = LecteurHTML()
        lecteur.feed(rep.text[:2_000_000])
        if url_finale.startswith("https://") and lecteur.ressources_http:
            constats.append(constat("moyen", "Contenu mixte (http dans une page https)",
                                    f"{len(lecteur.ressources_http)} ressource(s), ex : {lecteur.ressources_http[0]}",
                                    "Charger toutes les ressources en https://.", "Contenu"))
        if lecteur.formulaires_http:
            constats.append(constat("eleve", "Formulaire envoyé en clair",
                                    f"Le formulaire envoie vers {lecteur.formulaires_http[0]}",
                                    "Faire pointer le formulaire vers une adresse https://.", "Contenu"))
        if any(ch.isdigit() for ch in lecteur.generateur):
            constats.append(constat("faible", f"Logiciel révélé : {lecteur.generateur}",
                                    "La balise <meta generator> donne la version du CMS.",
                                    "Retirer la balise generator et garder le CMS à jour.", "Fuites d'infos"))

    # Score sur 100
    entetes_vus = {k: v for k, v in rep.headers.items() if k.lower() in ENTETES or k.lower() in ("server", "x-powered-by")}
    score = max(0, 100 - sum(POINTS[c["gravite"]] for c in constats if c["gravite"] != "info"))
    ordre = list(POINTS)
    constats.sort(key=lambda c: ordre.index(c["gravite"]))
    return {"url": url_finale, "statut": rep.status_code, "score": score, "constats": constats,
            "entetes": entetes_vus}


if __name__ == "__main__":
    # Test rapide en ligne de commande : python audit_site.py exemple.fr
    import json
    import sys
    print(json.dumps(auditer_site(sys.argv[1]), indent=2, ensure_ascii=False))
