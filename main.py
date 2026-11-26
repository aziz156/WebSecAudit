"""
WebSecAudit — Auditeur passif de configuration de sécurité des sites web.

Point d'entrée du programme (responsable : Saif, Étudiant 3).

Exemples :
    python main.py google.com github.com
    python main.py -f sites.txt
    python main.py -f sites.txt -w 10 -t 8 --formats html,json

Déroulement :
    1. lire les arguments de la ligne de commande        (argparse)
    2. préparer la liste des sites                       (audit/cibles.py)
    3. charger le barème                                 (audit/scoring.py)
    4. auditer tous les sites EN PARALLÈLE               (concurrent.futures + audit/auditeur.py)
    5. noter chaque site et comparer avec l'historique   (audit/scoring.py, audit/historique.py)
    6. afficher le classement et écrire les rapports     (report/)
"""
from __future__ import annotations

import argparse
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from audit import cibles as module_cibles
from audit import scoring
from audit.auditeur import auditer_site
from audit.historique import Historique, comparer
from report import export, html_report
from report.console import Console

VERSION = "1.0.0"
DOSSIER = Path(__file__).resolve().parent          # dossier du projet, d'où qu'on lance le script
FORMATS = ("html", "json", "csv")


def lire_arguments(arguments: list[str] | None = None) -> argparse.Namespace:
    analyseur = argparse.ArgumentParser(
        prog="websecaudit",
        description="Audite la configuration de sécurité de sites web (en-têtes HTTP, cookies, "
                    "certificat, TLS) sans aucune attaque, et produit une note et un rapport comparatif.",
        epilog="Exemple : python main.py -f sites.txt --formats html,csv",
    )
    analyseur.add_argument("sites", nargs="*", help="sites à auditer (ex. google.com https://github.com)")
    analyseur.add_argument("-f", "--fichier", help="fichier texte contenant un site par ligne")
    analyseur.add_argument("-w", "--workers", type=int, default=8,
                           help="nombre de sites audités en même temps (défaut : 8)")
    analyseur.add_argument("-t", "--timeout", type=float, default=10,
                           help="délai d'attente maximum par connexion, en secondes (défaut : 10)")
    analyseur.add_argument("-o", "--sortie", default=str(DOSSIER / "rapports"),
                           help="dossier où écrire les rapports (défaut : rapports/)")
    analyseur.add_argument("--formats", default="html,json,csv",
                           help="formats de rapport séparés par des virgules (défaut : html,json,csv)")
    analyseur.add_argument("--bareme", default=str(DOSSIER / "config" / "bareme.json"),
                           help="fichier de barème JSON (défaut : config/bareme.json)")
    analyseur.add_argument("--rapide", action="store_true",
                           help="ne pas tester TLS 1.0/1.1 (audit plus rapide)")
    analyseur.add_argument("--sans-historique", action="store_true",
                           help="ne pas enregistrer ni comparer avec les audits précédents")
    analyseur.add_argument("--sans-couleur", action="store_true", help="affichage sans couleurs")
    analyseur.add_argument("-v", "--version", action="version", version=f"WebSecAudit {VERSION}")
    args = analyseur.parse_args(arguments)

    # Vérifications : argparse vérifie le TYPE, nous vérifions les VALEURS.
    if not args.sites and not args.fichier:
        analyseur.error("indiquez au moins un site ou un fichier (-f sites.txt)")
    if not 1 <= args.workers <= 32:
        analyseur.error("--workers doit être compris entre 1 et 32")
    if not 1 <= args.timeout <= 60:
        analyseur.error("--timeout doit être compris entre 1 et 60 secondes")
    args.formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    inconnus = [f for f in args.formats if f not in FORMATS]
    if inconnus or not args.formats:
        analyseur.error(f"format(s) inconnu(s) : {', '.join(inconnus) or 'aucun'} (choix : {', '.join(FORMATS)})")
    return args


def auditer_tout(cibles: list[dict], bareme: dict, options: dict, workers: int, console: Console) -> list[dict]:
    """Audite tous les sites en parallèle.

    Pourquoi des THREADS ? L'audit passe presque tout son temps à ATTENDRE le
    réseau. Pendant qu'un thread attend une réponse, Python en fait travailler
    un autre (le GIL est libéré pendant les attentes réseau). 20 sites avec
    8 threads ≈ 3 « vagues » au lieu de 20 attentes l'une après l'autre."""
    resultats = []
    with ThreadPoolExecutor(max_workers=workers) as executeur:
        # submit() lance la tâche et renvoie un « futur » : une promesse de résultat.
        futurs = [executeur.submit(auditer_site, cible, bareme["seuils"], options) for cible in cibles]
        # as_completed() rend les futurs dans l'ordre où ils se TERMINENT.
        for numero, futur in enumerate(as_completed(futurs), start=1):
            resultat = futur.result()          # auditer_site ne lève jamais d'exception
            resultats.append(resultat)
            console.progression(numero, len(cibles), resultat, scoring.noter(resultat, bareme))
    return resultats


def principal(arguments: list[str] | None = None) -> int:
    args = lire_arguments(arguments)
    console = Console(couleurs=not args.sans_couleur)
    console.banniere(VERSION)

    # ── 1. Les sites ────────────────────────────────────────────────────
    saisies = list(args.sites)
    if args.fichier:
        try:
            saisies += module_cibles.lire_fichier(args.fichier)
        except OSError as exc:
            console.avertissement(f"Impossible de lire {args.fichier} : {exc.strerror or exc}")
            return 2
    cibles, rejets = module_cibles.preparer_cibles(saisies)
    for rejet in rejets:
        console.avertissement(f"Ignoré : {rejet}")
    if not cibles:
        console.avertissement("Aucun site valide à auditer.")
        return 2

    # ── 2. Le barème ────────────────────────────────────────────────────
    try:
        bareme = scoring.charger_bareme(args.bareme)
    except (OSError, ValueError, KeyError) as exc:
        console.avertissement(f"Barème invalide ({args.bareme}) : {exc}")
        return 2

    console.info(f"{len(cibles)} site(s) à auditer · {args.workers} en parallèle · délai {args.timeout:g} s"
                 + (" · mode rapide" if args.rapide else ""))
    print()

    # ── 3. L'audit, en parallèle ────────────────────────────────────────
    options = {"timeout": args.timeout, "anciennes_versions": not args.rapide}
    debut = time.perf_counter()
    try:
        resultats = auditer_tout(cibles, bareme, options, args.workers, console)
    except KeyboardInterrupt:
        console.avertissement("Audit interrompu (Ctrl+C).")
        return 130
    duree = round(time.perf_counter() - debut, 1)

    # ── 4. Notes, historique, classement ────────────────────────────────
    historique = None if args.sans_historique else Historique(Path(args.sortie) / "historique.db")
    sites = []
    for resultat in resultats:
        score = scoring.noter(resultat, bareme)
        site = {"resultat": resultat, "score": score, "evolution": None}
        if historique and score["note"] is not None:
            site["evolution"] = comparer(score, historique.precedent(resultat["hote"], resultat["port"]))
        if historique:
            historique.enregistrer(resultat, score)
        sites.append(site)
    if historique:
        historique.fermer()

    # Tri : meilleure note d'abord, sites injoignables à la fin.
    sites.sort(key=lambda s: (s["score"]["note"] is None, -(s["score"]["note"] or 0), s["resultat"]["hote"]))
    console.classement(sites)

    # ── 5. Rapports ─────────────────────────────────────────────────────
    sortie = Path(args.sortie)
    sortie.mkdir(parents=True, exist_ok=True)
    horodatage = datetime.now().strftime("%Y%m%d_%H%M%S")
    meta = {"nom": "WebSecAudit", "version": VERSION,
            "date": datetime.now().strftime("%d/%m/%Y à %H:%M"), "duree": duree}
    fichiers = []
    if "html" in args.formats:
        fichiers.append(html_report.generer(sites, sortie / f"rapport_{horodatage}.html", bareme, meta))
    if "json" in args.formats:
        fichiers.append(export.exporter_json(sites, sortie / f"resultats_{horodatage}.json", meta))
    if "csv" in args.formats:
        fichiers.append(export.exporter_csv(sites, sortie / f"resultats_{horodatage}.csv", bareme))

    print()
    console.info(f"Audit terminé en {duree} s.")
    for fichier in fichiers:
        console.info(f"Rapport : {fichier}")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(principal())
