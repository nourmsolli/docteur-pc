"""Historique des audits, enregistré dans un petit fichier SQLite (docteurpc.db).

SQLite est une base de données dans un seul fichier : rien à installer.
"""
import json
import sqlite3
from datetime import datetime
from pathlib import Path

FICHIER = Path(__file__).resolve().parent.parent / "docteurpc.db"


def connexion():
    con = sqlite3.connect(FICHIER)
    con.row_factory = sqlite3.Row
    return con


def initialiser():
    with connexion() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,          -- site, code, dependances
                cible TEXT NOT NULL,         -- l'adresse du site, ou un résumé
                score INTEGER,
                resultat TEXT NOT NULL,      -- le rapport complet en JSON
                date TEXT NOT NULL
            )""")


def enregistrer(type_audit, cible, resultat):
    with connexion() as con:
        cur = con.execute(
            "INSERT INTO audits (type, cible, score, resultat, date) VALUES (?, ?, ?, ?, ?)",
            (type_audit, cible[:200], resultat.get("score"), json.dumps(resultat, ensure_ascii=False),
             datetime.now().isoformat(timespec="seconds")),
        )
        return cur.lastrowid


def lister(limite=100):
    with connexion() as con:
        lignes = con.execute(
            "SELECT id, type, cible, score, date FROM audits ORDER BY id DESC LIMIT ?", (limite,)
        ).fetchall()
    return [dict(l) for l in lignes]


def lire(audit_id):
    with connexion() as con:
        l = con.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
    if not l:
        return None
    d = dict(l)
    d["resultat"] = json.loads(d["resultat"])
    return d


def supprimer(audit_id):
    with connexion() as con:
        return con.execute("DELETE FROM audits WHERE id = ?", (audit_id,)).rowcount > 0


def statistiques():
    with connexion() as con:
        total = con.execute("SELECT COUNT(*) FROM audits").fetchone()[0]
        moyenne = con.execute("SELECT AVG(score) FROM audits WHERE score IS NOT NULL").fetchone()[0]
        par_type = dict(con.execute("SELECT type, COUNT(*) FROM audits GROUP BY type").fetchall())
        evolution = [dict(l) for l in con.execute(
            "SELECT date, score, type FROM audits WHERE score IS NOT NULL ORDER BY id DESC LIMIT 20"
        ).fetchall()][::-1]
    return {
        "total": total,
        "score_moyen": round(moyenne) if moyenne is not None else None,
        "par_type": par_type,
        "evolution": evolution,
    }


# ======================= SOC : alertes, incidents, analyses =======================

def initialiser_soc():
    with connexion() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS alertes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT NOT NULL, derniere_vue TEXT NOT NULL, occurrences INTEGER DEFAULT 1,
                gravite TEXT, regle TEXT, mitre TEXT, technique TEXT, tactique TEXT,
                titre TEXT, detail TEXT, recommandation TEXT, source TEXT, preuves TEXT,
                statut TEXT DEFAULT 'nouvelle',      -- nouvelle, en_cours, resolue, faux_positif
                signature TEXT UNIQUE, incident_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titre TEXT NOT NULL, gravite TEXT, statut TEXT DEFAULT 'ouvert',  -- ouvert, analyse, confine, clos
                description TEXT, date_creation TEXT, date_maj TEXT
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER, date TEXT, texte TEXT, type TEXT DEFAULT 'note'
            );
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT, duree REAL, nouvelles INTEGER, resume TEXT
            );
        """)


def maintenant():
    return datetime.now().isoformat(timespec="seconds")


def ajouter_alertes(alertes):
    """Ajoute les alertes. Si la même existe déjà (même signature), on compte une occurrence de plus."""
    nouvelles = 0
    with connexion() as con:
        for a in alertes:
            existe = con.execute("SELECT id FROM alertes WHERE signature = ?", (a["signature"],)).fetchone()
            if existe:
                con.execute("UPDATE alertes SET derniere_vue = ?, occurrences = occurrences + 1 WHERE id = ?",
                            (maintenant(), existe["id"]))
                continue
            con.execute(
                """INSERT INTO alertes (date, derniere_vue, gravite, regle, mitre, technique, tactique, titre,
                   detail, recommandation, source, preuves, signature) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (maintenant(), maintenant(), a["gravite"], a["regle"], a["mitre"], a["technique"], a["tactique"],
                 a["titre"], a["detail"], a["recommandation"], a["source"],
                 json.dumps(a["preuves"][:10], ensure_ascii=False, default=str)[:20000], a["signature"]))
            nouvelles += 1
    return nouvelles


def lister_alertes(statut=None, gravite=None, limite=500):
    requete, params = "SELECT * FROM alertes WHERE 1=1", []
    if statut == "ouvertes":
        requete += " AND statut IN ('nouvelle', 'en_cours')"
    elif statut:
        requete += " AND statut = ?"; params.append(statut)
    if gravite:
        requete += " AND gravite = ?"; params.append(gravite)
    requete += """ ORDER BY CASE gravite WHEN 'critique' THEN 0 WHEN 'eleve' THEN 1 WHEN 'moyen' THEN 2
                   WHEN 'faible' THEN 3 ELSE 4 END, id DESC LIMIT ?"""
    params.append(limite)
    with connexion() as con:
        lignes = [dict(l) for l in con.execute(requete, params).fetchall()]
    for l in lignes:
        l["preuves"] = json.loads(l["preuves"] or "[]")
    return lignes


def lire_alerte(alerte_id):
    with connexion() as con:
        l = con.execute("SELECT * FROM alertes WHERE id = ?", (alerte_id,)).fetchone()
    if not l:
        return None
    d = dict(l)
    d["preuves"] = json.loads(d["preuves"] or "[]")
    return d


def changer_statut_alertes(ids, statut, incident_id=None):
    with connexion() as con:
        for i in ids:
            if incident_id is not None:
                con.execute("UPDATE alertes SET statut = ?, incident_id = ? WHERE id = ?", (statut, incident_id, i))
            else:
                con.execute("UPDATE alertes SET statut = ? WHERE id = ?", (statut, i))


def creer_incident(titre, gravite, description, alertes_ids):
    with connexion() as con:
        cur = con.execute("INSERT INTO incidents (titre, gravite, description, date_creation, date_maj) VALUES (?,?,?,?,?)",
                          (titre, gravite, description, maintenant(), maintenant()))
        iid = cur.lastrowid
        con.execute("INSERT INTO notes (incident_id, date, texte, type) VALUES (?,?,?,?)",
                    (iid, maintenant(), f"Incident créé avec {len(alertes_ids)} alerte(s).", "systeme"))
    changer_statut_alertes(alertes_ids, "en_cours", iid)
    return iid


def lister_incidents():
    with connexion() as con:
        return [dict(l) for l in con.execute(
            """SELECT i.*, (SELECT COUNT(*) FROM alertes a WHERE a.incident_id = i.id) AS nb_alertes
               FROM incidents i ORDER BY CASE statut WHEN 'clos' THEN 1 ELSE 0 END, id DESC""").fetchall()]


def lire_incident(iid):
    with connexion() as con:
        i = con.execute("SELECT * FROM incidents WHERE id = ?", (iid,)).fetchone()
        if not i:
            return None
        d = dict(i)
        d["alertes"] = [dict(a) for a in con.execute("SELECT * FROM alertes WHERE incident_id = ?", (iid,)).fetchall()]
        d["notes"] = [dict(n) for n in con.execute("SELECT * FROM notes WHERE incident_id = ? ORDER BY id", (iid,)).fetchall()]
    return d


def modifier_incident(iid, statut=None, gravite=None):
    with connexion() as con:
        avant = con.execute("SELECT statut, gravite FROM incidents WHERE id = ?", (iid,)).fetchone()
        if not avant:
            return False
        if statut and statut != avant["statut"]:
            con.execute("UPDATE incidents SET statut = ?, date_maj = ? WHERE id = ?", (statut, maintenant(), iid))
            con.execute("INSERT INTO notes (incident_id, date, texte, type) VALUES (?,?,?,?)",
                        (iid, maintenant(), f"Statut : {avant['statut']} → {statut}", "systeme"))
            if statut == "clos":
                con.execute("UPDATE alertes SET statut = 'resolue' WHERE incident_id = ?", (iid,))
        if gravite and gravite != avant["gravite"]:
            con.execute("UPDATE incidents SET gravite = ?, date_maj = ? WHERE id = ?", (gravite, maintenant(), iid))
    return True


def ajouter_note(iid, texte, type_="note"):
    with connexion() as con:
        con.execute("INSERT INTO notes (incident_id, date, texte, type) VALUES (?,?,?,?)", (iid, maintenant(), texte, type_))
        con.execute("UPDATE incidents SET date_maj = ? WHERE id = ?", (maintenant(), iid))


def enregistrer_analyse(duree, nouvelles, resume):
    with connexion() as con:
        con.execute("INSERT INTO analyses (date, duree, nouvelles, resume) VALUES (?,?,?,?)",
                    (maintenant(), duree, nouvelles, json.dumps(resume, ensure_ascii=False)))


def resume_soc():
    with connexion() as con:
        ouvertes = dict(con.execute(
            "SELECT gravite, COUNT(*) FROM alertes WHERE statut IN ('nouvelle','en_cours') GROUP BY gravite").fetchall())
        par_jour = [dict(l) for l in con.execute(
            """SELECT substr(date, 1, 10) AS jour, gravite, COUNT(*) AS n FROM alertes
               WHERE date >= date('now', '-13 days') GROUP BY jour, gravite ORDER BY jour""").fetchall()]
        tactiques = con.execute(
            """SELECT tactique, COUNT(*) FROM alertes WHERE tactique != '' AND statut != 'faux_positif'
               GROUP BY tactique ORDER BY 2 DESC""").fetchall()
        sources = con.execute("SELECT source, COUNT(*) FROM alertes GROUP BY source ORDER BY 2 DESC LIMIT 6").fetchall()
        incidents = con.execute("SELECT COUNT(*) FROM incidents WHERE statut != 'clos'").fetchone()[0]
        total = con.execute("SELECT COUNT(*) FROM alertes").fetchone()[0]
        derniere = con.execute("SELECT date, duree, nouvelles, resume FROM analyses ORDER BY id DESC LIMIT 1").fetchone()
        recentes = [dict(l) for l in con.execute(
            "SELECT id, date, gravite, titre, source, mitre, statut FROM alertes ORDER BY id DESC LIMIT 8").fetchall()]
    return {
        "ouvertes": ouvertes, "total_ouvertes": sum(ouvertes.values()), "total": total,
        "incidents_ouverts": incidents, "par_jour": par_jour,
        "tactiques": [list(t) for t in tactiques], "sources": [list(s) for s in sources],
        "derniere_analyse": ({**dict(derniere), "resume": json.loads(derniere["resume"])} if derniere else None),
        "recentes": recentes,
    }


# ======================= Réseau local, réponses, rapports =======================

def initialiser_v4():
    with connexion() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS appareils (
                mac TEXT PRIMARY KEY, ip TEXT, nom_reseau TEXT, fabricant TEXT,
                surnom TEXT DEFAULT '', approuve INTEGER DEFAULT 0, premier_vu TEXT, dernier_vu TEXT
            );
            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date TEXT, type TEXT, cible TEXT, resultat TEXT, ok INTEGER, actif INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS rapports (
                id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT, fichier TEXT, debut TEXT, fin TEXT
            );
        """)


def lister_appareils():
    with connexion() as con:
        return [dict(l) for l in con.execute("SELECT * FROM appareils ORDER BY approuve, dernier_vu DESC").fetchall()]


def enregistrer_appareil(a):
    with connexion() as con:
        con.execute("""INSERT INTO appareils (mac, ip, nom_reseau, fabricant, premier_vu, dernier_vu) VALUES (?,?,?,?,?,?)
                       ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, dernier_vu = excluded.dernier_vu,
                       nom_reseau = CASE WHEN excluded.nom_reseau != '' THEN excluded.nom_reseau ELSE nom_reseau END""",
                    (a["mac"], a["ip"], a["nom_reseau"], a["fabricant"], maintenant(), maintenant()))


def modifier_appareil(mac, surnom=None, approuve=None):
    with connexion() as con:
        if surnom is not None:
            con.execute("UPDATE appareils SET surnom = ? WHERE mac = ?", (surnom, mac))
        if approuve is not None:
            con.execute("UPDATE appareils SET approuve = ? WHERE mac = ?", (int(approuve), mac))


def supprimer_appareil(mac):
    with connexion() as con:
        con.execute("DELETE FROM appareils WHERE mac = ?", (mac,))


def journaliser_action(type_, cible, resultat, ok):
    with connexion() as con:
        con.execute("INSERT INTO actions (date, type, cible, resultat, ok) VALUES (?,?,?,?,?)",
                    (maintenant(), type_, cible, resultat, int(ok)))


def lister_actions(limite=200):
    with connexion() as con:
        return [dict(l) for l in con.execute("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limite,)).fetchall()]


def desactiver_blocage(ip):
    with connexion() as con:
        con.execute("UPDATE actions SET actif = 0 WHERE type = 'bloquer_ip' AND cible = ?", (ip,))


def ip_bloquees():
    with connexion() as con:
        return [dict(l) for l in con.execute(
            "SELECT cible AS ip, MAX(date) AS date FROM actions WHERE type = 'bloquer_ip' AND ok = 1 AND actif = 1 GROUP BY cible").fetchall()]


def enregistrer_rapport(fichier, debut, fin):
    with connexion() as con:
        con.execute("INSERT INTO rapports (date, fichier, debut, fin) VALUES (?,?,?,?)", (maintenant(), fichier, debut, fin))


def lister_rapports():
    with connexion() as con:
        return [dict(l) for l in con.execute("SELECT * FROM rapports ORDER BY id DESC").fetchall()]


def donnees_periode(debut, fin):
    """Tout ce qu'il faut pour le rapport hebdomadaire."""
    with connexion() as con:
        q = lambda sql, *p: [dict(l) for l in con.execute(sql, p).fetchall()]
        return {
            "alertes": q("SELECT * FROM alertes WHERE date BETWEEN ? AND ? ORDER BY id", debut, fin),
            "ouvertes": q("SELECT gravite, COUNT(*) AS n FROM alertes WHERE statut IN ('nouvelle','en_cours') GROUP BY gravite"),
            "incidents": q("SELECT * FROM incidents WHERE date_maj BETWEEN ? AND ? OR statut != 'clos'", debut, fin),
            "actions": q("SELECT * FROM actions WHERE date BETWEEN ? AND ?", debut, fin),
            "audits": q("SELECT type, cible, score, date FROM audits WHERE date BETWEEN ? AND ?", debut, fin),
            "appareils": q("SELECT * FROM appareils"),
            "analyses": q("SELECT COUNT(*) AS n FROM analyses WHERE date BETWEEN ? AND ?", debut, fin),
        }
