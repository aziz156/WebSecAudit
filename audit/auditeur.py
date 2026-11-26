"""
audit/auditeur.py — Audit complet d'UN site : enchaîne tous les contrôles.

C'est le « chef d'orchestre » : il appelle http_checker, cookie_checker et
tls_checker dans le bon ordre et range tous les résultats dans un seul
dictionnaire. main.py l'appelle une fois par site, dans des threads.

Règle d'or (BF11) : auditer_site() ne lève JAMAIS d'exception. Un site qui
plante devient un résultat « injoignable » ou « erreur », et les autres
sites continuent d'être audités normalement.
"""
from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import urlsplit

from audit import cookie_checker, http_checker, tls_checker

CONTROLES_TLS = ("cert_valide", "cert_expiration", "cert_cle_signature", "tls13", "tls_obsoletes_refuses")


def meme_site(a: str, b: str) -> bool:
    """google.com et www.google.com = même site ; google.com et google.fr = non."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def auditer_site(cible: dict, seuils: dict, options: dict) -> dict:
    """Point d'entrée : retourne toujours un résultat, même en cas de problème."""
    debut = time.perf_counter()
    resultat = {
        "saisie": cible["saisie"], "url": cible["url"], "hote": cible["hote"], "port": cible["port"],
        # Nom affiché : le port n'apparaît que s'il n'est pas le port HTTPS standard.
        "nom": cible["hote"] if cible["port"] == 443 else f"{cible['hote']}:{cible['port']}",
        "date": datetime.now().isoformat(timespec="seconds"),
        "statut": "ok",            # ok | injoignable | erreur
        "erreur": None,
        "https": True,             # False si le site n'offre pas HTTPS (→ note 0)
        "retrogradation": False,   # True si https:// renvoie vers http://
        "autre_domaine": None,     # domaine final s'il diffère de celui demandé
        "http": {}, "redirection": {}, "tls": {}, "cookies": [], "en_tetes": {},
        "controles": {},
    }
    try:
        _auditer(resultat, cible, seuils, options)
    except Exception as exc:       # filet de sécurité : un bug ne doit jamais tout arrêter
        resultat["statut"] = "erreur"
        resultat["erreur"] = f"Erreur inattendue ({type(exc).__name__}) : {exc}"
    resultat["duree"] = round(time.perf_counter() - debut, 2)
    return resultat


def _auditer(resultat: dict, cible: dict, seuils: dict, options: dict) -> None:
    timeout = options["timeout"]

    with http_checker.creer_session() as session:
        # ── Étape 1 : la page HTTPS ─────────────────────────────────────
        page = http_checker.recuperer_https(session, cible["url"], timeout)
        if not page["joignable"]:
            # HTTPS ne répond pas. Le site existe-t-il au moins en HTTP ?
            page_http = http_checker.recuperer_http(session, cible["hote"], timeout)
            if not page_http["joignable"]:
                resultat["statut"] = "injoignable"
                resultat["erreur"] = page["erreur"]
                return
            resultat["https"] = False
            resultat["erreur"] = "HTTPS indisponible — " + (page["erreur"] or "raison inconnue")
            page = page_http
        elif urlsplit(page["url_finale"]).scheme == "http":
            resultat["https"] = False                 # https:// renvoie vers http:// !
            resultat["retrogradation"] = True

        # La valeur des cookies ne doit jamais être conservée : on retire
        # les lignes brutes du résultat dès qu'elles sont analysées.
        lignes_cookies = page.pop("set_cookies", [])
        resultat["http"] = page
        en_tetes = page["en_tetes"]
        resultat["en_tetes"] = http_checker.en_tetes_pour_rapport(en_tetes)
        page.pop("en_tetes", None)                    # inutile de garder TOUS les en-têtes

        # ── Étape 2 : en-têtes, fuites, cookies ─────────────────────────
        resultat["controles"].update(http_checker.analyser_en_tetes(en_tetes, seuils))
        resultat["controles"].update(http_checker.analyser_fuites(en_tetes))
        resultat["cookies"], controles_cookies = cookie_checker.analyser_cookies(lignes_cookies)
        resultat["controles"].update(controles_cookies)

        # ── Étape 3 : redirection http:// → https:// ────────────────────
        redirection = http_checker.verifier_redirection(session, cible["hote"], cible["port"], timeout)
        resultat["redirection"] = {"chaine": redirection.pop("chaine")}
        resultat["controles"]["redirection_https"] = redirection

    # ── Étape 4 : certificat et TLS, sur l'hôte FINAL ──────────────────
    # (google.com redirige vers www.google.com : c'est www qui sert la page.)
    finale = urlsplit(page["url_finale"])
    hote_final = finale.hostname or cible["hote"]
    port_final = finale.port or (443 if finale.scheme == "https" else cible["port"])
    if not meme_site(hote_final, cible["hote"]):
        resultat["autre_domaine"] = hote_final

    if resultat["https"]:
        tls = tls_checker.analyser_tls(hote_final, port_final, timeout,
                                       tester_anciennes=options.get("anciennes_versions", True))
        tls["hote"] = hote_final
        resultat["tls"] = tls
        resultat["controles"].update(tls_checker.controles_tls(tls, seuils))
    else:
        raison = "HTTPS redirigé vers HTTP" if resultat["retrogradation"] else "Pas de HTTPS"
        for identifiant in CONTROLES_TLS:
            resultat["controles"][identifiant] = {"ratio": 0.0, "detail": raison}
