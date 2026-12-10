"""Rapport de sécurité hebdomadaire en PDF (bibliothèque reportlab)."""
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import db

DOSSIER = Path(__file__).resolve().parent.parent / "rapports"
NOMS = {"critique": "Critique", "eleve": "Élevé", "moyen": "Moyen", "faible": "Faible", "info": "Info"}
COULEURS = {"critique": "#d62845", "eleve": "#d9700f", "moyen": "#b88a00", "faible": "#3d6fd1", "info": "#6b7f92"}
VERT = colors.HexColor("#00a67a")


def _txt(s, n=120):
    """Nettoie un texte pour le PDF (les polices de base ne gèrent pas tous les symboles)."""
    s = str(s or "")[:n]
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("→", "->")
    return s.encode("latin-1", "replace").decode("latin-1")


def _tableau(lignes, largeurs):
    t = Table(lignes, colWidths=largeurs, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0a1017")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f7")]),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d7de")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def generer(jours=7):
    fin = datetime.now()
    debut = fin - timedelta(days=jours)
    d = db.donnees_periode(debut.isoformat(timespec="seconds"), fin.isoformat(timespec="seconds"))
    DOSSIER.mkdir(exist_ok=True)
    nom = f"rapport-securite-{fin:%Y-%m-%d-%H%M}.pdf"
    chemin = DOSSIER / nom

    st = getSampleStyleSheet()
    titre = ParagraphStyle("t", parent=st["Title"], textColor=colors.HexColor("#0a1017"), alignment=0, fontSize=22)
    h2 = ParagraphStyle("h", parent=st["Heading2"], textColor=VERT, spaceBefore=14)
    p = ParagraphStyle("p", parent=st["BodyText"], fontSize=9.5, leading=13)
    petit = ParagraphStyle("s", parent=p, fontSize=8, textColor=colors.HexColor("#555555"))
    c = []
    c.append(Paragraph("Docteur PC · Rapport de sécurité", titre))
    c.append(Paragraph(f"Période du {debut:%d/%m/%Y} au {fin:%d/%m/%Y} · généré le {fin:%d/%m/%Y à %H:%M}", petit))
    c.append(Spacer(1, 10))

    par_grav = Counter(a["gravite"] for a in d["alertes"])
    ouvertes = {o["gravite"]: o["n"] for o in d["ouvertes"]}
    niveau = "CRITIQUE" if ouvertes.get("critique") else "ÉLEVÉ" if ouvertes.get("eleve") else "MODÉRÉ" if ouvertes.get("moyen") else "FAIBLE"
    c.append(Paragraph("Résumé", h2))
    resume = [["Indicateur", "Valeur"],
              ["Niveau de menace actuel", niveau],
              ["Nouvelles alertes sur la période", str(len(d["alertes"]))],
              ["Alertes encore ouvertes", str(sum(ouvertes.values()))],
              ["Incidents suivis", str(len(d["incidents"]))],
              ["Actions de réponse (blocages, arrêts)", str(len(d["actions"]))],
              ["Analyses automatiques effectuées", str(d["analyses"][0]["n"] if d["analyses"] else 0)],
              ["Appareils connus sur le réseau", f"{len(d['appareils'])} (dont {sum(1 for a in d['appareils'] if not a['approuve'])} non approuvés)"]]
    c.append(_tableau(resume, [9 * cm, 7 * cm]))

    c.append(Paragraph("Alertes par gravité", h2))
    lignes = [["Gravité", "Nouvelles (période)", "Ouvertes (maintenant)"]]
    for g in NOMS:
        if par_grav.get(g) or ouvertes.get(g):
            lignes.append([Paragraph(f'<font color="{COULEURS[g]}"><b>{NOMS[g]}</b></font>', p), str(par_grav.get(g, 0)), str(ouvertes.get(g, 0))])
    c.append(_tableau(lignes, [6 * cm, 5 * cm, 5 * cm]) if len(lignes) > 1 else Paragraph("Aucune alerte.", p))

    if d["alertes"]:
        c.append(Paragraph("Principales alertes", h2))
        ordre = list(NOMS)
        top = sorted(d["alertes"], key=lambda a: (ordre.index(a["gravite"]), a["id"]))[:25]
        lignes = [["Date", "Gravité", "Alerte", "MITRE", "Statut"]]
        for a in top:
            lignes.append([a["date"][:10], NOMS[a["gravite"]], Paragraph(_txt(a["titre"]), p), a["mitre"], a["statut"]])
        c.append(_tableau(lignes, [2.2 * cm, 1.8 * cm, 8.4 * cm, 1.8 * cm, 2.2 * cm]))
        tactiques = Counter(a["tactique"] for a in d["alertes"] if a["tactique"])
        if tactiques:
            c.append(Paragraph("Tactiques MITRE ATT&amp;CK observées", h2))
            c.append(_tableau([["Tactique", "Alertes"]] + [[t, str(n)] for t, n in tactiques.most_common()], [10 * cm, 6 * cm]))

    if d["incidents"]:
        c.append(Paragraph("Incidents", h2))
        lignes = [["N°", "Titre", "Gravité", "Statut"]]
        for i in d["incidents"]:
            lignes.append([f"INC-{i['id']:04d}", Paragraph(_txt(i["titre"]), p), NOMS.get(i["gravite"], ""), i["statut"]])
        c.append(_tableau(lignes, [2.2 * cm, 9.8 * cm, 2 * cm, 2.4 * cm]))

    if d["actions"]:
        c.append(Paragraph("Actions de réponse", h2))
        lignes = [["Date", "Action", "Cible", "Résultat"]]
        for a in d["actions"]:
            lignes.append([a["date"][:16].replace("T", " "), a["type"], _txt(a["cible"], 40), Paragraph(_txt(a["resultat"]), p)])
        c.append(_tableau(lignes, [3 * cm, 3 * cm, 4 * cm, 6.4 * cm]))

    if d["audits"]:
        c.append(Paragraph("Audits réalisés", h2))
        lignes = [["Date", "Type", "Cible", "Score"]] + [[a["date"][:10], a["type"], Paragraph(_txt(a["cible"], 80), p), str(a["score"])] for a in d["audits"]]
        c.append(_tableau(lignes, [2.4 * cm, 2.6 * cm, 9.4 * cm, 2 * cm]))

    c.append(Paragraph("Recommandations", h2))
    recos = []
    if ouvertes.get("critique"):
        recos.append("Traite en priorité les alertes critiques ouvertes (voir la page Alertes).")
    if any(not a["approuve"] for a in d["appareils"]):
        recos.append("Vérifie les appareils non approuvés dans la page Réseau local et approuve ceux que tu reconnais.")
    recos += ["Garde Windows et ton antivirus à jour.", "Utilise un gestionnaire de mots de passe et la double authentification partout.",
              "Fais une sauvegarde de tes fichiers importants (disque externe ou cloud)."]
    for r in recos:
        c.append(Paragraph("• " + r, p))

    doc = SimpleDocTemplate(str(chemin), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title="Rapport de sécurité Docteur PC")
    doc.build(c)
    db.enregistrer_rapport(nom, debut.isoformat(timespec="seconds"), fin.isoformat(timespec="seconds"))
    return nom


def rapport_du(jours=7):
    """Faut-il générer le rapport hebdomadaire ?"""
    liste = db.lister_rapports()
    if liste:
        reference = liste[0]["date"]
    else:  # pas encore de rapport : on attend une semaine d'utilisation
        with db.connexion() as con:
            reference = con.execute("SELECT MIN(date) FROM analyses").fetchone()[0]
        if not reference:
            return False
    return datetime.now() - datetime.fromisoformat(reference) >= timedelta(days=jours)
