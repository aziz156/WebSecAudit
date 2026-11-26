"""
report/export.py — Export des résultats bruts en JSON et en CSV (BF10).

Responsable : Saif (Étudiant 3).

  • JSON : tout le détail, lisible par un autre programme.
  • CSV  : une ligne par site, à ouvrir dans Excel. Séparateur « ; » et
    encodage « utf-8-sig » : c'est ce qu'Excel attend en français pour
    afficher correctement les colonnes et les accents.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path


def exporter_json(sites: list[dict], chemin: Path, meta: dict) -> Path:
    donnees = {"outil": meta, "sites": sites}
    with open(chemin, "w", encoding="utf-8") as fichier:
        # ensure_ascii=False : garde les accents lisibles ; default=str : convertit
        # en texte tout objet que JSON ne connaît pas (sécurité anti-plantage).
        json.dump(donnees, fichier, ensure_ascii=False, indent=2, default=str)
    return chemin


def exporter_csv(sites: list[dict], chemin: Path, bareme: dict) -> Path:
    categories = [(c["id"], c["nom"]) for c in bareme["categories"]]
    entetes = (["Rang", "Site", "URL finale", "Statut", "Note", "Lettre"]
               + [f"{nom} (%)" for _, nom in categories]
               + ["Plafond appliqué", "Évolution", "Erreur", "Date", "Durée (s)"])

    with open(chemin, "w", encoding="utf-8-sig", newline="") as fichier:
        ecrivain = csv.writer(fichier, delimiter=";")
        ecrivain.writerow(entetes)
        for rang, site in enumerate(sites, start=1):
            res, score = site["resultat"], site["score"]
            pourcentages = {c["id"]: c["pourcentage"] for c in score["categories"]}
            evolution = site.get("evolution")
            ecrivain.writerow(
                [rang, res["nom"], res.get("http", {}).get("url_finale", ""), res["statut"],
                 score["note"] if score["note"] is not None else "", score["lettre"] or ""]
                + [pourcentages.get(cid, "") if pourcentages.get(cid) is not None else "" for cid, _ in categories]
                + [score["plafond"] or "", f"{evolution['evolution']:+d}" if evolution else "",
                   res["erreur"] or "", res["date"], res["duree"]])
    return chemin
