"""
audit/http_checker.py — Contrôles HTTP (BF2, BF3, BF4, BF11).

Responsable : Aziz (Étudiant 2).

Ce module :
  1. récupère la page HTTPS d'un site en suivant les redirections ;
  2. vérifie que http:// redirige bien vers https:// ;
  3. analyse les en-têtes de sécurité de la réponse ;
  4. repère les en-têtes qui révèlent la technologie du serveur.

Principe éthique : on se comporte comme un navigateur ordinaire. De simples
requêtes GET, on lit les en-têtes, on ne télécharge jamais le contenu de la
page et on n'envoie aucune donnée au site. Aucune attaque, aucun payload.

Les fonctions d'ANALYSE (analyser_en_tetes, analyser_fuites…) ne font aucune
requête réseau : elles reçoivent un dictionnaire d'en-têtes. On peut donc les
tester sans Internet (voir tests/test_en_tetes.py).
"""
from __future__ import annotations

import re
import ssl
from urllib.parse import urljoin, urlsplit

import certifi
import requests
import urllib3
from requests.adapters import HTTPAdapter

# L'outil s'annonce honnêtement : les administrateurs qui lisent leurs
# journaux savent qui les a contactés et pourquoi.
USER_AGENT = "WebSecAudit/1.0 (audit passif de configuration; projet etudiant)"
MAX_REDIRECTIONS = 5

# Quand un certificat est invalide, on refait la requête SANS vérification,
# uniquement pour lire les en-têtes. urllib3 afficherait un avertissement à
# chaque fois : on le coupe, car ce choix est volontaire et le problème de
# certificat est de toute façon signalé et pénalisé par tls_checker.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Valeurs de Referrer-Policy qui n'envoient jamais l'adresse complète
# d'une page vers un autre site.
REFERRER_SURES = {"no-referrer", "same-origin", "strict-origin",
                  "strict-origin-when-cross-origin"}

# En-têtes recopiés dans le rapport (nom d'affichage → nom en minuscules).
EN_TETES_AFFICHES = {
    "Strict-Transport-Security": "strict-transport-security",
    "Content-Security-Policy": "content-security-policy",
    "Content-Security-Policy-Report-Only": "content-security-policy-report-only",
    "X-Frame-Options": "x-frame-options",
    "X-Content-Type-Options": "x-content-type-options",
    "Referrer-Policy": "referrer-policy",
    "Permissions-Policy": "permissions-policy",
    "Server": "server",
    "X-Powered-By": "x-powered-by",
    "X-AspNet-Version": "x-aspnet-version",
}


def _res(ratio: float | None, detail: str) -> dict:
    """Résultat d'un contrôle : ratio 1 = réussi, 0 = échoué, entre les deux =
    partiel, None = non applicable (exclu du calcul de la note)."""
    return {"ratio": ratio, "detail": detail}


# ─────────────────────────────── Réseau ────────────────────────────────

def creer_session() -> requests.Session:
    """Une session par site : elle garde la connexion ouverte entre les requêtes.
    (Une session requests ne doit pas être partagée entre threads.)"""
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    session.max_redirects = MAX_REDIRECTIONS
    return session


def traduire_erreur(exc: Exception) -> str:
    """Transforme une exception technique en message clair (BF11)."""
    texte = str(exc)
    # L'ordre compte : SSLError et Timeout sont des cas particuliers de ConnectionError.
    if isinstance(exc, requests.exceptions.SSLError):
        code = re.search(r"\[SSL: ([A-Z0-9_]+)\]", texte)    # ex. [SSL: CERTIFICATE_VERIFY_FAILED]
        return "Erreur TLS" + (f" ({code.group(1)})" if code else "")
    if isinstance(exc, requests.exceptions.Timeout):
        return "Délai d'attente dépassé : le site ne répond pas"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return f"Trop de redirections (plus de {MAX_REDIRECTIONS})"
    if isinstance(exc, requests.exceptions.ConnectionError):
        if any(m in texte for m in ("NameResolution", "getaddrinfo", "Name or service not known",
                                    "nodename nor servname")):
            return "Nom de domaine introuvable (échec DNS)"
        if "refused" in texte.lower() or "10061" in texte:
            return "Connexion refusée par le serveur"
        return "Connexion impossible : " + texte[:160]
    return f"{type(exc).__name__} : {texte[:160]}"


def recuperer(session: requests.Session, url: str, timeout: float,
              verifier: bool = True, suivre: bool = True) -> requests.Response:
    """Envoie un GET. stream=True + close() : on lit les en-têtes sans
    télécharger le corps de la page (plus rapide, plus discret)."""
    reponse = session.get(url, timeout=timeout, allow_redirects=suivre,
                          stream=True, verify=verifier)
    reponse.close()
    return reponse


def _set_cookies(reponse: requests.Response) -> list[str]:
    """Récupère TOUTES les lignes Set-Cookie brutes d'une réponse.
    requests fusionne les en-têtes répétés ; on passe donc par urllib3
    (reponse.raw) pour garder chaque cookie séparé avec ses attributs."""
    try:
        return list(reponse.raw.headers.getlist("Set-Cookie"))
    except AttributeError:
        valeur = reponse.headers.get("Set-Cookie")
        return [valeur] if valeur else []


def _en_tetes_minuscules(reponse: requests.Response) -> dict[str, str]:
    """Les noms d'en-têtes HTTP ne tiennent pas compte de la casse :
    on les met tous en minuscules pour les comparer facilement."""
    return {nom.lower(): valeur.strip() for nom, valeur in reponse.headers.items()}


class AdaptateurTLS(HTTPAdapter):
    """Permet à requests d'utiliser NOTRE contexte TLS (ici : vieilles versions acceptées)."""

    def __init__(self, contexte: ssl.SSLContext):
        self.contexte = contexte
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self.contexte
        return super().init_poolmanager(*args, **kwargs)


def session_tls_ancien(verifier: bool) -> requests.Session:
    """Session qui accepte aussi TLS 1.0/1.1. Utilisée UNIQUEMENT quand un serveur
    refuse TLS 1.2 et 1.3 : sans elle, on ne pourrait pas lire ses en-têtes et le
    site serait faussement classé « injoignable ». La faiblesse est ensuite
    signalée et pénalisée par tls_checker."""
    contexte = ssl.create_default_context(cafile=certifi.where())
    if not verifier:
        contexte.check_hostname = False
        contexte.verify_mode = ssl.CERT_NONE
    contexte.minimum_version = ssl.TLSVersion.TLSv1
    contexte.set_ciphers("ALL:@SECLEVEL=0")
    session = creer_session()
    session.mount("https://", AdaptateurTLS(contexte))
    return session


def _recuperer_tls_ancien(url: str, timeout: float, infos: dict) -> requests.Response | None:
    """2e chance pour un serveur qui ne parle que TLS 1.0/1.1."""
    for verifier in (True, False):
        try:
            with session_tls_ancien(verifier) as session:
                reponse = recuperer(session, url, timeout, verifier=verifier)
            infos["tls_obsolete_seulement"] = True
            if not verifier:
                infos["verifie"] = False
            return reponse
        except requests.exceptions.SSLError as exc:
            if verifier and "CERTIFICATE_VERIFY_FAILED" in str(exc):
                continue                    # certificat refusé : on réessaie sans vérification
            infos["erreur"] = traduire_erreur(exc)
            return None
        except (requests.exceptions.RequestException, ValueError) as exc:
            infos["erreur"] = traduire_erreur(exc)
            return None
    return None


def recuperer_https(session: requests.Session, url: str, timeout: float) -> dict:
    """Récupère la page HTTPS (BF2) et rassemble tout ce qu'il faut analyser."""
    infos = {"joignable": False, "verifie": True, "erreur": None, "erreur_tls": None,
             "tls_obsolete_seulement": False,
             "code": None, "url_finale": url, "chaine": [], "en_tetes": {},
             "set_cookies": []}
    try:
        reponse = recuperer(session, url, timeout)
    except requests.exceptions.SSLError as exc:
        infos["erreur_tls"] = traduire_erreur(exc)
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            # Certificat refusé : on refait la requête sans vérification
            # pour pouvoir quand même analyser les en-têtes.
            infos["verifie"] = False
            try:
                reponse = recuperer(session, url, timeout, verifier=False)
            except requests.exceptions.RequestException as exc2:
                infos["erreur"] = traduire_erreur(exc2)
                return infos
        else:
            # Handshake refusé : le serveur ne parle peut-être que TLS 1.0/1.1.
            reponse = _recuperer_tls_ancien(url, timeout, infos)
            if reponse is None:
                return infos
    except requests.exceptions.RequestException as exc:
        infos["erreur"] = traduire_erreur(exc)
        return infos

    toutes = list(reponse.history) + [reponse]       # chaque étape de la chaîne
    infos.update(
        joignable=True,
        code=reponse.status_code,
        url_finale=reponse.url,
        chaine=[{"code": r.status_code, "url": r.url} for r in toutes],
        en_tetes=_en_tetes_minuscules(reponse),
        # Cookies déposés pendant toute la chaîne de redirections HTTPS.
        set_cookies=[ligne for r in toutes if r.url.startswith("https://")
                     for ligne in _set_cookies(r)],
    )
    return infos


def recuperer_http(session: requests.Session, hote: str, timeout: float) -> dict:
    """Plan B quand HTTPS ne répond pas : le site existe-t-il au moins en HTTP ?"""
    infos = {"joignable": False, "erreur": None, "code": None, "url_finale": f"http://{hote}/",
             "chaine": [], "en_tetes": {}, "set_cookies": []}
    try:
        reponse = recuperer(session, f"http://{hote}/", timeout)
    except requests.exceptions.RequestException as exc:
        infos["erreur"] = traduire_erreur(exc)
        return infos
    infos.update(joignable=True, code=reponse.status_code, url_finale=reponse.url,
                 chaine=[{"code": r.status_code, "url": r.url}
                         for r in list(reponse.history) + [reponse]],
                 en_tetes=_en_tetes_minuscules(reponse),
                 set_cookies=_set_cookies(reponse))
    return infos


def verifier_redirection(session: requests.Session, hote: str, port: int,
                         timeout: float) -> dict:
    """http://hote/ redirige-t-il vers https:// ? (BF2)

    On suit les redirections À LA MAIN (suivre=False) : on s'arrête dès qu'une
    adresse en https:// apparaît, sans avoir besoin de la contacter."""
    if port != 443:
        return {**_res(None, "Port HTTPS non standard : test de redirection non applicable"),
                "chaine": []}

    url, chaine = f"http://{hote}/", []
    for _ in range(MAX_REDIRECTIONS + 1):
        try:
            reponse = recuperer(session, url, timeout, suivre=False)
        except requests.exceptions.RequestException as exc:
            if not chaine:
                # Rien n'écoute en HTTP : aucune page n'est servie en clair.
                return {**_res(1.0, "Aucune page servie en HTTP (port 80 fermé ou filtré)"),
                        "chaine": chaine}
            return {**_res(0.0, "Redirection interrompue : " + traduire_erreur(exc)),
                    "chaine": chaine}

        chaine.append({"code": reponse.status_code, "url": url})
        destination = reponse.headers.get("Location")
        if not (300 <= reponse.status_code < 400 and destination):
            return {**_res(0.0, f"La version HTTP répond directement (code {reponse.status_code}) "
                                "sans rediriger vers HTTPS"), "chaine": chaine}

        url = urljoin(url, destination)          # « Location » peut être relative
        if urlsplit(url).scheme == "https":
            chaine.append({"code": None, "url": url})
            return {**_res(1.0, f"http:// redirige vers {url}"), "chaine": chaine}

    return {**_res(0.0, "Trop de redirections HTTP sans arriver en HTTPS"), "chaine": chaine}


# ─────────────────────── Analyse des en-têtes (BF3) ────────────────────

def lire_hsts(valeur: str) -> tuple[int | None, bool, bool]:
    """« max-age=31536000; includeSubDomains; preload » → (31536000, True, True)"""
    max_age, sous_domaines, preload = None, False, False
    for directive in valeur.split(";"):
        directive = directive.strip().lower()
        if directive.startswith("max-age"):
            trouve = re.match(r'max-age\s*=\s*"?(\d+)"?', directive)
            if trouve:
                max_age = int(trouve.group(1))
        elif directive == "includesubdomains":
            sous_domaines = True
        elif directive == "preload":
            preload = True
    return max_age, sous_domaines, preload


def lire_csp(valeur: str) -> dict[str, list[str]]:
    """« default-src 'self'; img-src * » → {"default-src": ["'self'"], "img-src": ["*"]}"""
    directives: dict[str, list[str]] = {}
    for morceau in valeur.split(";"):
        mots = morceau.strip().split()
        if mots:
            # Règle CSP : si une directive est répétée, seule la première compte.
            directives.setdefault(mots[0].lower(), [m.lower() for m in mots[1:]])
    return directives


def problemes_csp(directives: dict[str, list[str]]) -> list[str]:
    """Liste ce qui affaiblit la CSP pour les scripts (pour csp_stricte)."""
    # script-src décide pour les scripts ; s'il est absent, default-src s'applique.
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return ["ni script-src ni default-src : les scripts ne sont pas restreints"]

    problemes = []
    # Avec un nonce ou un hachage, les navigateurs modernes ignorent 'unsafe-inline'.
    nonce_ou_hachage = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                           for s in sources)
    if "'unsafe-inline'" in sources and not nonce_ou_hachage:
        problemes.append("'unsafe-inline' autorise les scripts injectés dans la page")
    for joker in ("*", "http:", "https:", "data:"):
        if joker in sources:
            problemes.append(f"la source {joker} autorise des scripts venant de presque partout")
    return problemes


def analyser_en_tetes(en_tetes: dict[str, str], seuils: dict) -> dict[str, dict]:
    """Contrôle les 6 en-têtes de sécurité. en_tetes : noms en minuscules."""
    controles = {}

    # 1) HSTS : « n'utilise que HTTPS pour ce site pendant max-age secondes »
    hsts = en_tetes.get("strict-transport-security")
    max_age = None
    if hsts is not None:
        max_age, sous_domaines, preload = lire_hsts(hsts)
    if hsts is None:
        controles["hsts_present"] = _res(0.0, "En-tête Strict-Transport-Security absent")
        controles["hsts_robuste"] = _res(0.0, "Pas de HSTS")
    elif not max_age:
        controles["hsts_present"] = _res(0.0, f"HSTS présent mais désactivé (max-age nul ou absent) : « {hsts} »")
        controles["hsts_robuste"] = _res(0.0, "HSTS désactivé")
    else:
        controles["hsts_present"] = _res(1.0, f"HSTS actif : max-age={max_age} s (≈ {max_age // 86400} jours)")
        manques = []
        if max_age < seuils["hsts_max_age_min"]:
            manques.append(f"max-age inférieur à {seuils['hsts_max_age_min'] // 86400} jours")
        if not sous_domaines:
            manques.append("includeSubDomains absent")
        if manques:
            controles["hsts_robuste"] = _res((2 - len(manques)) / 2, " ; ".join(manques).capitalize())
        else:
            controles["hsts_robuste"] = _res(1.0, "Durée suffisante et includeSubDomains présent"
                                             + (" (+ preload)" if preload else ""))

    # 2) CSP : d'où les scripts, images, cadres… ont le droit de venir
    csp = en_tetes.get("content-security-policy")
    directives = lire_csp(csp) if csp else {}
    if csp is None:
        report_only = "content-security-policy-report-only" in en_tetes
        controles["csp_presente"] = _res(0.0, "En-tête Content-Security-Policy absent"
                                         + (" (seulement Report-Only, qui ne bloque rien)" if report_only else ""))
        controles["csp_stricte"] = _res(0.0, "Pas de CSP")
    else:
        controles["csp_presente"] = _res(1.0, f"CSP présente ({len(directives)} directive(s))")
        problemes = problemes_csp(directives)
        if problemes:
            controles["csp_stricte"] = _res(0.0, " ; ".join(problemes))
        else:
            controles["csp_stricte"] = _res(1.0, "Aucune source dangereuse pour les scripts")

    # 3) Clickjacking : la CSP frame-ancestors est la protection moderne,
    #    X-Frame-Options l'ancienne. L'une des deux suffit.
    ancetres = directives.get("frame-ancestors")
    xfo = en_tetes.get("x-frame-options", "").strip().upper()
    if ancetres is not None and "*" not in ancetres:
        controles["anti_clickjacking"] = _res(1.0, "CSP frame-ancestors " + " ".join(ancetres))
    elif xfo in ("DENY", "SAMEORIGIN"):
        controles["anti_clickjacking"] = _res(1.0, f"X-Frame-Options : {xfo}")
    elif xfo:
        controles["anti_clickjacking"] = _res(0.0, f"X-Frame-Options a une valeur obsolète ou invalide : {xfo}")
    else:
        controles["anti_clickjacking"] = _res(0.0, "Ni X-Frame-Options ni CSP frame-ancestors : "
                                                   "le site peut être affiché dans un cadre piégé")

    # 4) nosniff
    if en_tetes.get("x-content-type-options", "").strip().lower() == "nosniff":
        controles["nosniff"] = _res(1.0, "X-Content-Type-Options : nosniff")
    else:
        controles["nosniff"] = _res(0.0, "X-Content-Type-Options absent ou différent de nosniff")

    # 5) Referrer-Policy : si plusieurs valeurs, le navigateur garde la dernière qu'il comprend
    referrer = en_tetes.get("referrer-policy")
    if referrer:
        valeurs = [v.strip().lower() for v in referrer.split(",") if v.strip()]
        effective = valeurs[-1] if valeurs else ""
        if effective in REFERRER_SURES:
            controles["referrer_policy"] = _res(1.0, f"Referrer-Policy : {effective}")
        else:
            controles["referrer_policy"] = _res(0.0, f"Referrer-Policy : {effective} "
                                                     "(laisse partir l'adresse complète des pages)")
    else:
        controles["referrer_policy"] = _res(0.0, "Referrer-Policy absent")

    # 6) Permissions-Policy
    if en_tetes.get("permissions-policy"):
        controles["permissions_policy"] = _res(1.0, "Permissions-Policy présent")
    else:
        controles["permissions_policy"] = _res(0.0, "Permissions-Policy absent")

    return controles


# ─────────────────────── Fuites d'informations (BF4) ───────────────────

def analyser_fuites(en_tetes: dict[str, str]) -> dict[str, dict]:
    """Repère les en-têtes qui révèlent la technologie et sa version."""
    controles = {}

    serveur = en_tetes.get("server")
    if serveur and re.search(r"\d", serveur):          # un chiffre = un numéro de version
        controles["server_sans_version"] = _res(0.0, f"Server : {serveur} (version exposée)")
    else:
        controles["server_sans_version"] = _res(1.0, f"Server : {serveur}" if serveur
                                                else "En-tête Server absent")

    bavards = [f"{affiche} : {en_tetes[nom]}" for affiche, nom in
               (("X-Powered-By", "x-powered-by"), ("X-AspNet-Version", "x-aspnet-version"),
                ("X-AspNetMvc-Version", "x-aspnetmvc-version")) if nom in en_tetes]
    if bavards:
        controles["pas_x_powered_by"] = _res(0.0, "Technologie exposée — " + " ; ".join(bavards))
    else:
        controles["pas_x_powered_by"] = _res(1.0, "Aucun en-tête X-Powered-By / X-AspNet-Version")
    return controles


def en_tetes_pour_rapport(en_tetes: dict[str, str]) -> dict[str, str | None]:
    """Valeurs brutes des en-têtes de sécurité, pour les afficher dans le rapport."""
    return {affiche: en_tetes.get(nom) for affiche, nom in EN_TETES_AFFICHES.items()}
