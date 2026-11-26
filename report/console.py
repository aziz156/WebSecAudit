"""
report/console.py — Affichage dans le terminal : progression et classement (BF10).

Responsable : Saif (Étudiant 3).

Les couleurs utilisent les codes ANSI (ex. « \\033[32m » = vert). Ils sont
désactivés automatiquement si la sortie n'est pas un vrai terminal (fichier,
redirection) ou si la variable d'environnement NO_COLOR existe (convention
standard), et avec l'option --sans-couleur.
"""
from __future__ import annotations

import os
import sys

COULEUR_LETTRE = {"A+": "1;32", "A": "32", "B": "36", "C": "33", "D": "38;5;208", "F": "31"}


def _activer_ansi_windows() -> bool:
    """Les anciennes consoles Windows n'interprètent les codes ANSI qu'après
    activation du mode « terminal virtuel » (ENABLE_VIRTUAL_TERMINAL_PROCESSING)."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        noyau = ctypes.windll.kernel32
        sortie = noyau.GetStdHandle(-11)                 # -11 = sortie standard
        mode = ctypes.c_uint32()
        if noyau.GetConsoleMode(sortie, ctypes.byref(mode)):
            noyau.SetConsoleMode(sortie, mode.value | 0x0004)
            return True
    except (AttributeError, OSError):
        pass
    return False


class Console:
    def __init__(self, couleurs: bool = True):
        # Évite un plantage si le terminal ne sait pas afficher un caractère.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        self.couleurs = (couleurs and sys.stdout.isatty() and "NO_COLOR" not in os.environ
                         and _activer_ansi_windows())

    def c(self, texte: str, code: str) -> str:
        return f"\033[{code}m{texte}\033[0m" if self.couleurs else texte

    def lettre(self, lettre: str | None) -> str:
        if not lettre:
            return self.c("  — ", "90")
        return self.c(f"{lettre:^4}", COULEUR_LETTRE.get(lettre, "0"))

    @staticmethod
    def barre(note: int, largeur: int = 20) -> str:
        pleins = round(largeur * note / 100)
        return "█" * pleins + "░" * (largeur - pleins)

    def banniere(self, version: str) -> None:
        print(self.c(f"\n  ◆ WebSecAudit {version}", "1;36")
              + self.c(" — audit passif de configuration de sécurité web", "90"))
        print(self.c("  " + "─" * 64, "90"))

    def info(self, texte: str) -> None:
        print(self.c("  › ", "36") + texte)

    def avertissement(self, texte: str) -> None:
        print(self.c("  ! ", "33") + texte)

    def progression(self, numero: int, total: int, res: dict, score: dict) -> None:
        """Une ligne par site, dès que son audit est terminé."""
        compteur = self.c(f"[{numero:>{len(str(total))}}/{total}]", "90")
        if res["statut"] != "ok":
            erreur = (res["erreur"] or res["statut"])[:70]          # une ligne, pas un roman
            print(f"  {compteur} {self.c('✗', '31')} {res['nom']:<34} {self.c(erreur, '31')}")
            return
        duree = self.c(f"{res['duree']} s", "90")
        print(f"  {compteur} {self.c('✓', '32')} {res['nom']:<34} "
              f"{score['note']:>3}/100 {self.lettre(score['lettre'])} {duree}")

    def classement(self, sites: list[dict]) -> None:
        print(self.c("\n  CLASSEMENT", "1"))
        print(self.c("  " + "─" * 64, "90"))
        for rang, site in enumerate(sites, start=1):
            res, score = site["resultat"], site["score"]
            if score["note"] is None:
                print(f"  {rang:>2}. {res['nom']:<30} {self.c('injoignable', '90')}")
                continue
            couleur = COULEUR_LETTRE.get(score["lettre"], "0")
            evolution = ""
            if site.get("evolution"):
                delta = site["evolution"]["evolution"]
                evolution = self.c(f"  {delta:+d}", "32" if delta > 0 else "31" if delta < 0 else "90")
            print(f"  {rang:>2}. {res['nom']:<30} {self.c(self.barre(score['note']), couleur)} "
                  f"{score['note']:>3} {self.lettre(score['lettre'])}{evolution}")
            if score["plafond"]:
                print(self.c(f"      ⚠ {score['plafond']}", "33"))
