"""
audit/historique.py — Historique des audits dans une base SQLite (BF12).

Responsable : Saif (Étudiant 3).

À chaque exécution, la note de chaque site est enregistrée. À l'exécution
suivante, on compare : la note a-t-elle monté ou baissé ? Quels problèmes
ont été corrigés, lesquels sont apparus ?

Sécurité : toutes les requêtes SQL utilisent des paramètres « ? ». Les
valeurs ne sont jamais collées dans le texte SQL, ce qui rend toute
injection SQL impossible (même avec un nom de domaine piégé).
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    date    TEXT NOT NULL,
    hote    TEXT NOT NULL,
    port    INTEGER NOT NULL,
    statut  TEXT NOT NULL,
    note    INTEGER,
    lettre  TEXT,
    echecs  TEXT NOT NULL          -- liste JSON des contrôles échoués
);
CREATE INDEX IF NOT EXISTS idx_audits_hote ON audits (hote, port, id);
"""


class Historique:
    def __init__(self, chemin: str | Path):
        Path(chemin).parent.mkdir(parents=True, exist_ok=True)
        self.connexion = sqlite3.connect(chemin)
        self.connexion.executescript(SCHEMA)

    def precedent(self, hote: str, port: int) -> dict | None:
        """Dernier audit RÉUSSI de ce site, ou None s'il n'y en a pas."""
        ligne = self.connexion.execute(
            "SELECT date, note, lettre, echecs FROM audits "
            "WHERE hote = ? AND port = ? AND statut = 'ok' ORDER BY id DESC LIMIT 1",
            (hote, port),
        ).fetchone()
        if ligne is None:
            return None
        return {"date": ligne[0], "note": ligne[1], "lettre": ligne[2], "echecs": json.loads(ligne[3])}

    def enregistrer(self, resultat: dict, score: dict) -> None:
        echecs = [c["id"] for c in score["controles"] if c["statut"] in ("echec", "partiel")]
        self.connexion.execute(
            "INSERT INTO audits (date, hote, port, statut, note, lettre, echecs) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (resultat["date"], resultat["hote"], resultat["port"], resultat["statut"],
             score["note"], score["lettre"], json.dumps(echecs)),
        )
        self.connexion.commit()

    def fermer(self) -> None:
        self.connexion.close()


def comparer(score: dict, precedent: dict | None) -> dict | None:
    """Compare l'audit actuel avec le précédent."""
    if precedent is None or score["note"] is None:
        return None
    titres = {c["id"]: c["titre"] for c in score["controles"]}
    actuels = {c["id"] for c in score["controles"] if c["statut"] in ("echec", "partiel")}
    anciens = set(precedent["echecs"])
    return {
        "date_precedente": precedent["date"],
        "note_precedente": precedent["note"],
        "lettre_precedente": precedent["lettre"],
        "evolution": score["note"] - (precedent["note"] or 0),
        "corriges": [titres.get(i, i) for i in sorted(anciens - actuels)],
        "nouveaux": [titres.get(i, i) for i in sorted(actuels - anciens)],
    }
