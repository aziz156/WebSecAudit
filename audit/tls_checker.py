"""
audit/tls_checker.py — Contrôle du certificat X.509 et de la configuration TLS (BF6, BF7).

Responsable : Rana (Étudiant 1).

Fonctionnement en 3 temps :

  1. Handshake VÉRIFIÉ (comme un navigateur) : on contrôle la chaîne de
     confiance, le nom et les dates. S'il réussit, le certificat est valide.

  2. Si le certificat est refusé, handshake NON VÉRIFIÉ : on récupère quand
     même le certificat pour expliquer POURQUOI il est refusé (expiré ?
     auto-signé ? mauvais nom ?). Cette connexion sert uniquement à lire le
     certificat : aucune donnée n'est échangée.

  3. Test des versions obsolètes : on tente un handshake en n'autorisant QUE
     TLS 1.0, puis QUE TLS 1.1. S'il réussit, le serveur accepte encore cette
     vieille version : c'est une faiblesse.

Les fonctions decrire_certificat, nom_correspond et controles_tls ne font pas
de réseau : elles sont testables hors ligne (tests/test_tls.py).
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

# Messages d'erreur d'OpenSSL → explication en français.
# L'ordre compte : le cas le plus précis d'abord.
TRADUCTIONS = [
    ("certificate has expired", "le certificat est expiré"),
    ("certificate is not yet valid", "le certificat n'est pas encore valide"),
    ("self-signed certificate in certificate chain",
     "la chaîne contient un certificat auto-signé non reconnu"),
    ("self signed certificate in certificate chain",
     "la chaîne contient un certificat auto-signé non reconnu"),
    ("self-signed certificate", "le certificat est auto-signé (aucune autorité de confiance ne l'a signé)"),
    ("self signed certificate", "le certificat est auto-signé (aucune autorité de confiance ne l'a signé)"),
    ("unable to get local issuer certificate", "l'autorité qui a signé le certificat n'est pas reconnue"),
    ("unable to verify the first certificate", "la chaîne de certificats est incomplète"),
    ("hostname mismatch", "le certificat n'est pas valable pour ce nom de domaine"),
    ("certificate has been revoked", "le certificat a été révoqué"),
]


def _res(ratio: float | None, detail: str) -> dict:
    return {"ratio": ratio, "detail": detail}


# ───────────────────────────── Connexions ──────────────────────────────

def contexte_verifie() -> ssl.SSLContext:
    """Contexte « navigateur » : vérifie la chaîne de confiance, le nom et les dates.
    certifi fournit la liste des autorités de confiance de Mozilla : le résultat
    est le même sous Windows et sous Linux (et identique à celui de requests)."""
    return ssl.create_default_context(cafile=certifi.where())


def contexte_non_verifie() -> ssl.SSLContext:
    """Contexte SANS vérification, utilisé seulement pour LIRE un certificat refusé."""
    contexte = ssl.create_default_context()
    contexte.check_hostname = False        # Python impose cet ordre : d'abord le nom…
    contexte.verify_mode = ssl.CERT_NONE   # …puis la vérification du certificat
    return contexte


def poignee_de_main(hote: str, port: int, contexte: ssl.SSLContext,
                    timeout: float) -> tuple[str, str, bytes]:
    """Ouvre une connexion TCP, fait le handshake TLS, puis referme tout.
    Retourne (version négociée, suite de chiffrement, certificat en binaire DER)."""
    with socket.create_connection((hote, port), timeout=timeout) as brut:
        # server_hostname : envoyé au serveur (SNI) pour qu'il présente le bon
        # certificat, et utilisé par le client pour vérifier le nom.
        with contexte.wrap_socket(brut, server_hostname=hote) as tls:
            return tls.version(), tls.cipher()[0], tls.getpeercert(binary_form=True)


def tester_version(hote: str, port: int, nom_version: str, timeout: float) -> bool | None:
    """Le serveur accepte-t-il ENCORE cette vieille version ?
    True = acceptée (faiblesse), False = refusée (bien), None = impossible à tester."""
    version = getattr(ssl.TLSVersion, nom_version, None)     # ex. ssl.TLSVersion.TLSv1
    if version is None:
        return None
    try:
        contexte = contexte_non_verifie()
        contexte.minimum_version = version     # on n'autorise QUE cette version
        contexte.maximum_version = version
        # OpenSSL 3 bloque TLS 1.0/1.1 par défaut (« niveau de sécurité » 1+).
        # SECLEVEL=0 lève ce blocage côté client, uniquement pour ce test.
        contexte.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None                            # notre OpenSSL ne sait plus parler cette version

    try:
        with socket.create_connection((hote, port), timeout=timeout) as brut:
            with contexte.wrap_socket(brut, server_hostname=hote):
                return True                    # handshake réussi : version acceptée
    except ssl.SSLError as exc:
        if "NO_PROTOCOLS_AVAILABLE" in str(getattr(exc, "reason", "")) + str(exc):
            return None                        # le problème vient de notre côté, pas du serveur
        return False                           # le serveur a refusé : c'est ce qu'on veut
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return False                           # le serveur a coupé la connexion = refus
    except OSError:
        return None                            # délai dépassé, réseau… : on ne sait pas


def traduire_verification(exc: ssl.SSLCertVerificationError) -> str:
    message = (getattr(exc, "verify_message", None) or str(exc)).lower()
    for anglais, francais in TRADUCTIONS:
        if anglais in message:
            return francais
    return message


# ────────────────────────── Lecture du certificat ──────────────────────

def _attribut(nom: x509.Name, oid) -> str | None:
    """Lit un champ (CN, O…) dans le sujet ou l'émetteur d'un certificat."""
    valeurs = nom.get_attributes_for_oid(oid)
    return str(valeurs[0].value) if valeurs else None


def decrire_cle(cle) -> tuple[str, int | None]:
    """Type et taille de la clé publique du certificat."""
    if isinstance(cle, rsa.RSAPublicKey):
        return "RSA", cle.key_size
    if isinstance(cle, ec.EllipticCurvePublicKey):
        return f"ECDSA ({cle.curve.name})", cle.curve.key_size
    if isinstance(cle, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(cle, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(cle, dsa.DSAPublicKey):
        return "DSA", cle.key_size
    return type(cle).__name__, None


def cle_suffisante(type_cle: str, bits: int | None, seuils: dict) -> bool:
    if bits is None:
        return False
    if type_cle == "RSA":
        return bits >= seuils["rsa_bits_min"]
    if type_cle.startswith("ECDSA"):
        return bits >= seuils["ec_bits_min"]
    return type_cle in ("Ed25519", "Ed448")      # DSA : obsolète, refusé


def nom_correspond(hote: str, noms: list[str]) -> bool:
    """Le certificat couvre-t-il ce nom ? Gère les jokers : *.exemple.com
    couvre a.exemple.com mais PAS exemple.com ni a.b.exemple.com."""
    hote = hote.lower().rstrip(".")
    for nom in noms:
        nom = (nom or "").lower().rstrip(".")
        if nom == hote:
            return True
        if nom.startswith("*.") and hote.endswith(nom[1:]) and hote.count(".") == nom.count("."):
            return True
    return False


def decrire_certificat(der: bytes, hote: str) -> dict:
    """Décode le certificat (format binaire DER) et en extrait l'essentiel."""
    cert = x509.load_der_x509_certificate(der)
    maintenant = datetime.now(timezone.utc)
    debut, fin = cert.not_valid_before_utc, cert.not_valid_after_utc

    # SAN (Subject Alternative Name) : la liste officielle des noms couverts.
    try:
        noms = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        noms = []
    cn = _attribut(cert.subject, NameOID.COMMON_NAME)

    type_cle, bits = decrire_cle(cert.public_key())
    try:
        algo = cert.signature_hash_algorithm
        hachage = algo.name if algo else "intégré (EdDSA)"
    except UnsupportedAlgorithm:
        hachage = "inconnu"

    return {
        "sujet": cn or cert.subject.rfc4514_string(),
        "emetteur": (_attribut(cert.issuer, NameOID.ORGANIZATION_NAME)
                     or _attribut(cert.issuer, NameOID.COMMON_NAME)
                     or cert.issuer.rfc4514_string()),
        "emetteur_cn": _attribut(cert.issuer, NameOID.COMMON_NAME),
        "noms": noms[:20],
        "nb_noms": len(noms),
        "debut": debut.strftime("%Y-%m-%d"),
        "fin": fin.strftime("%Y-%m-%d"),
        "jours_restants": (fin - maintenant).days,
        "auto_signe": cert.issuer == cert.subject,
        "nom_correspond": nom_correspond(hote, noms or [cn]),
        "type_cle": type_cle,
        "bits": bits,
        "hachage": hachage,
        "numero_serie": format(cert.serial_number, "X"),
    }


# ─────────────────────────── Analyse complète ──────────────────────────

def contexte_ancien(verifier: bool) -> ssl.SSLContext:
    """Contexte qui accepte AUSSI TLS 1.0 et 1.1. Utilisé seulement quand un
    serveur refuse toutes les versions modernes : sinon on ne pourrait même
    pas lire son certificat, et le site serait faussement « injoignable »."""
    contexte = contexte_verifie() if verifier else contexte_non_verifie()
    contexte.minimum_version = ssl.TLSVersion.TLSv1
    contexte.set_ciphers("ALL:@SECLEVEL=0")
    return contexte


def analyser_tls(hote: str, port: int, timeout: float, tester_anciennes: bool = True) -> dict:
    """Fait les connexions et rassemble les faits. Ne lève pas d'exception."""
    infos = {"disponible": False, "verifie": False, "erreur_verification": None,
             "erreur": None, "version": None, "chiffrement": None,
             "certificat": None, "anciennes_versions": {}, "anciennes_testees": tester_anciennes}
    der = None

    # 1er essai : contexte moderne (TLS 1.2 et 1.3). 2e essai, seulement si le
    # serveur refuse le handshake : contexte qui accepte aussi les vieilles versions.
    for ancien in (False, True):
        try:
            contexte = contexte_ancien(True) if ancien else contexte_verifie()
            infos["version"], infos["chiffrement"], der = poignee_de_main(hote, port, contexte, timeout)
            infos["verifie"] = True
            break
        except ssl.SSLCertVerificationError as exc:   # certificat refusé → on va le lire quand même
            infos["erreur_verification"] = traduire_verification(exc)
            try:
                contexte = contexte_ancien(False) if ancien else contexte_non_verifie()
                infos["version"], infos["chiffrement"], der = poignee_de_main(hote, port, contexte, timeout)
                break
            except (OSError, ValueError) as exc2:     # ssl.SSLError hérite d'OSError
                infos["erreur"] = f"Handshake impossible : {exc2}"
                return infos
        except ssl.SSLError as exc:                   # handshake refusé (versions incompatibles…)
            if not ancien:
                continue                              # → 2e essai avec les vieilles versions
            infos["erreur"] = f"Handshake TLS impossible : {exc}"
            return infos
        except ValueError as exc:                     # notre OpenSSL ne sait plus parler TLS 1.0
            infos["erreur"] = f"Handshake TLS impossible : {exc}"
            return infos
        except OSError as exc:                        # refus, délai, DNS…
            infos["erreur"] = f"Connexion TLS impossible : {exc}"
            return infos

    infos["disponible"] = True
    if der:
        infos["certificat"] = decrire_certificat(der, hote)
    if tester_anciennes:
        for nom, affichage in (("TLSv1", "TLS 1.0"), ("TLSv1_1", "TLS 1.1")):
            infos["anciennes_versions"][affichage] = tester_version(hote, port, nom, timeout)
    return infos


def controles_tls(infos: dict, seuils: dict) -> dict[str, dict]:
    """Transforme les faits récoltés en résultats de contrôles notables."""
    if not infos.get("disponible"):
        raison = infos.get("erreur") or "TLS indisponible"
        return {cid: _res(0.0, raison) for cid in
                ("cert_valide", "cert_expiration", "cert_cle_signature", "tls13", "tls_obsoletes_refuses")}

    controles = {}
    cert = infos.get("certificat")

    if infos["verifie"]:
        controles["cert_valide"] = _res(1.0, f"Certificat reconnu, émis par {cert['emetteur']}"
                                        if cert else "Certificat reconnu")
    else:
        controles["cert_valide"] = _res(0.0, "Certificat refusé : " + (infos["erreur_verification"] or "raison inconnue"))

    if cert:
        jours = cert["jours_restants"]
        if jours < 0:
            controles["cert_expiration"] = _res(0.0, f"Expiré depuis {-jours} jour(s) (le {cert['fin']})")
        elif jours < seuils["jours_avant_expiration"]:
            controles["cert_expiration"] = _res(0.0, f"Expire dans {jours} jour(s), le {cert['fin']} : à renouveler vite")
        else:
            controles["cert_expiration"] = _res(1.0, f"Valide encore {jours} jours (jusqu'au {cert['fin']})")

        cle_ok = cle_suffisante(cert["type_cle"], cert["bits"], seuils)
        hachage_ok = cert["hachage"].lower() not in ("md5", "sha1", "inconnu")
        detail = f"Clé {cert['type_cle']} {cert['bits']} bits, signature {cert['hachage'].upper()}"
        if not cle_ok:
            detail += " — clé trop faible"
        if not hachage_ok:
            detail += " — algorithme de signature obsolète"
        controles["cert_cle_signature"] = _res(1.0 if cle_ok and hachage_ok else 0.0, detail)
    else:
        controles["cert_expiration"] = _res(None, "Certificat illisible")
        controles["cert_cle_signature"] = _res(None, "Certificat illisible")

    version = infos.get("version")
    if version == "TLSv1.3":
        controles["tls13"] = _res(1.0, f"TLS 1.3 négocié ({infos.get('chiffrement')})")
    else:
        controles["tls13"] = _res(0.0, f"Le serveur a négocié {version} : TLS 1.3 non pris en charge")

    anciennes = infos.get("anciennes_versions") or {}
    acceptees = [v for v, r in anciennes.items() if r is True]
    refusees = [v for v, r in anciennes.items() if r is False]
    if not infos.get("anciennes_testees", True):
        controles["tls_obsoletes_refuses"] = _res(None, "Test non effectué (option --rapide)")
    elif acceptees:
        controles["tls_obsoletes_refuses"] = _res(0.0, "Versions obsolètes ACCEPTÉES : " + ", ".join(acceptees))
    elif refusees:
        detail = "Versions obsolètes refusées : " + ", ".join(refusees)
        if len(refusees) < len(anciennes):
            detail += " (les autres n'ont pas pu être testées depuis ce poste)"
        controles["tls_obsoletes_refuses"] = _res(1.0, detail)
    else:
        controles["tls_obsoletes_refuses"] = _res(None, "Non testable depuis ce poste "
                                                        "(OpenSSL local ne propose plus TLS 1.0/1.1)")
    return controles
