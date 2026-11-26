"""
audit/cibles.py — Lecture et normalisation des sites à auditer (BF1).

Responsable : Saif (Étudiant 3).

L'utilisateur peut écrire un site de plusieurs façons : « google.com »,
« https://www.google.com/ », « GitHub.com:443 »… Ce module transforme chaque
saisie en une cible propre et unique, sous la forme d'un dictionnaire :

    {"saisie": "google.com", "hote": "google.com", "port": 443,
     "url": "https://google.com/"}
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

# Un « label » DNS est un morceau entre deux points (ex. « www », « google »).
# Règles : lettres, chiffres et tirets, 1 à 63 caractères, pas de tiret au
# début ni à la fin. (?!-) et (?<!-) sont des vérifications « sans consommer ».
_LABEL_DNS = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normaliser(saisie: str) -> dict:
    """Transforme une saisie libre en cible propre. Lève ValueError si invalide."""
    texte = saisie.strip()
    if not texte:
        raise ValueError("cible vide")

    # Sans protocole, on suppose HTTPS : c'est la version qu'on audite.
    # (La redirection depuis http:// est testée à part, par http_checker.)
    if "://" not in texte:
        texte = "https://" + texte

    morceaux = urlsplit(texte)            # découpe : protocole, hôte, port, chemin…
    if morceaux.scheme not in ("http", "https"):
        raise ValueError(f"protocole non pris en charge : {morceaux.scheme}")

    try:
        port = morceaux.port              # None si aucun port n'est écrit
    except ValueError:                    # ex. « site.com:abc »
        raise ValueError("port invalide") from None

    hote = (morceaux.hostname or "").rstrip(".")   # hostname est déjà en minuscules
    if not hote:
        raise ValueError("nom de domaine manquant")

    # Les domaines avec accents (ex. « café.fr ») sont convertis en ASCII
    # (« xn--caf-dma.fr ») : c'est ce format que le DNS comprend.
    try:
        hote = hote.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("nom de domaine invalide") from None

    if not all(_LABEL_DNS.match(label) for label in hote.split(".")):
        raise ValueError("nom de domaine invalide")

    port = port or 443
    chemin = morceaux.path or "/"
    if morceaux.query:
        chemin += "?" + morceaux.query
    adresse = hote if port == 443 else f"{hote}:{port}"

    return {"saisie": saisie.strip(), "hote": hote, "port": port,
            "url": f"https://{adresse}{chemin}"}


def lire_fichier(chemin: str | Path) -> list[str]:
    """Lit un fichier de sites : une cible par ligne, # pour les commentaires."""
    # « utf-8-sig » accepte aussi les fichiers enregistrés par le Bloc-notes
    # de Windows, qui ajoute parfois un caractère invisible (BOM) au début.
    contenu = Path(chemin).read_text(encoding="utf-8-sig")
    saisies = []
    for ligne in contenu.splitlines():
        ligne = ligne.split("#", 1)[0].strip()   # on retire le commentaire éventuel
        if ligne:
            saisies.append(ligne)
    return saisies


def preparer_cibles(saisies: list[str]) -> tuple[list[dict], list[str]]:
    """Normalise toutes les saisies, supprime les doublons et liste les rejets."""
    cibles, rejets, deja_vus = [], [], set()
    for saisie in saisies:
        try:
            cible = normaliser(saisie)
        except ValueError as erreur:
            rejets.append(f"{saisie} → {erreur}")
            continue
        cle = (cible["hote"], cible["port"])     # « google.com » et « https://google.com/ » = même site
        if cle not in deja_vus:
            deja_vus.add(cle)
            cibles.append(cible)
    return cibles, rejets
