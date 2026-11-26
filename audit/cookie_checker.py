"""
audit/cookie_checker.py — Contrôle des attributs de sécurité des cookies (BF5).

Responsable : Aziz (Étudiant 2).

Un serveur dépose un cookie avec un en-tête de ce type :

    Set-Cookie: session=a8f3...; Path=/; Secure; HttpOnly; SameSite=Lax
                └── nom=valeur ┘ └──────────── attributs ─────────────┘

On vérifie trois attributs :
  • Secure   : le cookie ne voyage que sur HTTPS (jamais en clair) ;
  • HttpOnly : JavaScript ne peut pas le lire (protège contre le vol par XSS) ;
  • SameSite : le cookie n'est pas envoyé depuis un autre site (protège contre CSRF).

Vie privée : on ne garde JAMAIS la valeur d'un cookie, seulement son nom
et ses attributs. La valeur peut être un identifiant de session.
"""
from __future__ import annotations


def lire_set_cookie(ligne: str) -> dict | None:
    """« session=abc; Secure; SameSite=Lax » → {"nom": "session", "secure": True, ...}"""
    morceaux = [m.strip() for m in ligne.split(";")]
    nom = morceaux[0].split("=", 1)[0].strip()     # on garde le nom, on jette la valeur
    if not nom:
        return None

    attributs = {}
    for morceau in morceaux[1:]:
        cle, _, valeur = morceau.partition("=")      # « SameSite=Lax » → ("SameSite", "=", "Lax")
        attributs[cle.strip().lower()] = valeur.strip()

    samesite = attributs.get("samesite", "").capitalize() or None   # « lax » → « Lax »
    return {"nom": nom,
            "secure": "secure" in attributs,
            "httponly": "httponly" in attributs,
            "samesite": samesite}


def analyser_cookies(lignes: list[str]) -> tuple[list[dict], dict[str, dict]]:
    """Analyse toutes les lignes Set-Cookie. Retourne (cookies, contrôles).

    Les points sont donnés au prorata : 3 cookies sur 4 avec Secure → 75 %
    des points de cookie_secure. Aucun cookie → rien à protéger → 100 %."""
    cookies: dict[str, dict] = {}
    for ligne in lignes:
        cookie = lire_set_cookie(ligne)
        if cookie:
            cookies[cookie["nom"]] = cookie          # même nom déposé 2 fois : le dernier gagne
    liste = list(cookies.values())

    if not liste:
        rien = {"ratio": 1.0, "detail": "Aucun cookie déposé : rien à protéger"}
        return [], {"cookie_secure": dict(rien), "cookie_httponly": dict(rien),
                    "cookie_samesite": dict(rien)}

    regles = {
        "cookie_secure": ("Secure", lambda c: c["secure"]),
        "cookie_httponly": ("HttpOnly", lambda c: c["httponly"]),
        # SameSite=None désactive volontairement la protection : non conforme.
        "cookie_samesite": ("SameSite=Lax/Strict", lambda c: c["samesite"] in ("Lax", "Strict")),
    }
    controles = {}
    for identifiant, (attribut, est_conforme) in regles.items():
        manquants = [c["nom"] for c in liste if not est_conforme(c)]
        conformes = len(liste) - len(manquants)
        detail = f"{conformes}/{len(liste)} cookie(s) avec {attribut}"
        if manquants:
            detail += " — sans : " + ", ".join(manquants[:6]) + ("…" if len(manquants) > 6 else "")
        controles[identifiant] = {"ratio": conformes / len(liste), "detail": detail}
    return liste, controles
