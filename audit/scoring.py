"""
audit/scoring.py — Calcul de la note et de la lettre (BF8).

Responsable : Saif (Étudiant 3).

Séparation des rôles : les checkers MESURENT (chaque contrôle reçoit un
ratio entre 0 et 1), ce module JUGE (il applique le barème de
config/bareme.json). Changer le barème ne demande donc aucune modification
du code.

Calcul :
  points d'un contrôle = points du barème × ratio
  note = total obtenu / total des contrôles applicables × 100
  Un contrôle « non applicable » (ratio None) est retiré du calcul : on ne
  pénalise pas un site pour un test qu'on n'a pas pu faire.

Plafonds (règles bloquantes) :
  • pas de HTTPS (ou HTTPS qui renvoie vers HTTP) → note 0 ;
  • certificat invalide → note plafonnée (20 par défaut) : de bons en-têtes ne
    compensent pas un HTTPS qui n'authentifie plus le serveur.
"""
from __future__ import annotations

import json
from pathlib import Path


def charger_bareme(chemin: str | Path) -> dict:
    """Lit le barème JSON et vérifie qu'il totalise bien 100 points."""
    with open(chemin, encoding="utf-8") as fichier:
        bareme = json.load(fichier)
    total = sum(c["points"] for cat in bareme["categories"] for c in cat["controles"])
    if abs(total - 100) > 1e-9:
        raise ValueError(f"le barème doit totaliser 100 points (actuellement {total})")
    return bareme


def lettre_pour(note: int, bareme: dict) -> str:
    """Les seuils sont rangés du plus haut au plus bas : le premier atteint gagne."""
    for lettre, seuil in bareme["lettres"]:
        if note >= seuil:
            return lettre
    return "F"


def noter(resultat: dict, bareme: dict) -> dict:
    """Calcule la note d'un site à partir de ses contrôles."""
    if resultat["statut"] != "ok":
        return {"note": None, "lettre": None, "categories": [], "controles": [],
                "priorites": [], "plafond": None}

    obtenus = maximum = 0.0
    categories, controles = [], []

    for categorie in bareme["categories"]:
        cat_points = cat_max = 0.0
        for regle in categorie["controles"]:
            mesure = resultat["controles"].get(regle["id"],
                                               {"ratio": None, "detail": "Contrôle non effectué"})
            ratio = mesure["ratio"]
            if ratio is None:
                points, statut = 0.0, "na"
            else:
                points = regle["points"] * ratio
                cat_points += points
                cat_max += regle["points"]
                statut = "ok" if ratio >= 1 else ("partiel" if ratio > 0 else "echec")
            controles.append({
                "id": regle["id"], "categorie": categorie["nom"], "titre": regle["titre"],
                "points": round(points, 1), "max": regle["points"], "statut": statut,
                "detail": mesure["detail"], "pourquoi": regle["pourquoi"],
                "recommandation": regle["recommandation"],
            })
        categories.append({
            "id": categorie["id"], "nom": categorie["nom"],
            "points": round(cat_points, 1), "max": cat_max,
            "pourcentage": round(100 * cat_points / cat_max) if cat_max else None,
        })
        obtenus += cat_points
        maximum += cat_max

    note = round(100 * obtenus / maximum) if maximum else 0

    plafond = None
    if not resultat["https"]:
        note = 0
        plafond = ("HTTPS redirige vers HTTP : note ramenée à 0" if resultat.get("retrogradation")
                   else "Site sans HTTPS : note ramenée à 0")
    elif not resultat["controles"].get("cert_valide", {}).get("ratio"):
        limite = bareme["seuils"]["plafond_certificat_invalide"]
        if note > limite:
            note = limite
            plafond = f"Certificat invalide : note plafonnée à {limite}/100"

    # Priorités de correction : ce qui fait perdre le plus de points en premier.
    priorites = sorted((c for c in controles if c["statut"] in ("echec", "partiel")),
                       key=lambda c: c["max"] - c["points"], reverse=True)

    return {"note": note, "lettre": lettre_pour(note, bareme), "categories": categories,
            "controles": controles, "priorites": priorites, "plafond": plafond}
