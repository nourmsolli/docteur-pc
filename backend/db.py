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
