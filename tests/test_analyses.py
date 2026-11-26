"""
Tests unitaires de WebSecAudit — ils fonctionnent SANS Internet.

Lancer :  python -m unittest -v

Chaque test donne une entrée connue à une fonction d'analyse et vérifie que
la sortie est celle attendue. Si quelqu'un modifie le code et casse une
règle, le test correspondant échoue immédiatement.
"""
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from audit import cibles, cookie_checker, http_checker, scoring, tls_checker
from audit.historique import comparer

BAREME = scoring.charger_bareme(Path(__file__).resolve().parent.parent / "config" / "bareme.json")
SEUILS = BAREME["seuils"]


class TestCibles(unittest.TestCase):
    def test_ajoute_https(self):
        cible = cibles.normaliser("Example.com")
        self.assertEqual(cible["url"], "https://example.com/")
        self.assertEqual(cible["port"], 443)

    def test_port_personnalise(self):
        self.assertEqual(cibles.normaliser("site.fr:8443")["url"], "https://site.fr:8443/")

    def test_rejette_les_saisies_invalides(self):
        for saisie in ("", "ftp://site.fr", "site..fr", "-site.fr", "site.fr:abc", "a b.fr"):
            with self.subTest(saisie=saisie), self.assertRaises(ValueError):
                cibles.normaliser(saisie)

    def test_doublons_supprimes(self):
        liste, rejets = cibles.preparer_cibles(["google.com", "https://google.com/", "GOOGLE.COM", "x..y"])
        self.assertEqual(len(liste), 1)
        self.assertEqual(len(rejets), 1)

    def test_domaine_accentue(self):
        self.assertEqual(cibles.normaliser("café.fr")["hote"], "xn--caf-dma.fr")


class TestEnTetes(unittest.TestCase):
    PARFAIT = {
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
    }

    def test_site_parfait(self):
        controles = http_checker.analyser_en_tetes(self.PARFAIT, SEUILS)
        self.assertTrue(all(c["ratio"] == 1.0 for c in controles.values()), controles)

    def test_aucun_en_tete(self):
        controles = http_checker.analyser_en_tetes({}, SEUILS)
        self.assertTrue(all(c["ratio"] == 0.0 for c in controles.values()))

    def test_hsts_court_sans_sous_domaines(self):
        controles = http_checker.analyser_en_tetes({"strict-transport-security": "max-age=3600"}, SEUILS)
        self.assertEqual(controles["hsts_present"]["ratio"], 1.0)
        self.assertEqual(controles["hsts_robuste"]["ratio"], 0.0)

    def test_hsts_desactive(self):
        controles = http_checker.analyser_en_tetes({"strict-transport-security": "max-age=0"}, SEUILS)
        self.assertEqual(controles["hsts_present"]["ratio"], 0.0)

    def test_csp_faible(self):
        h = {"content-security-policy": "script-src 'self' 'unsafe-inline' *"}
        controles = http_checker.analyser_en_tetes(h, SEUILS)
        self.assertEqual(controles["csp_presente"]["ratio"], 1.0)
        self.assertEqual(controles["csp_stricte"]["ratio"], 0.0)

    def test_unsafe_inline_neutralise_par_nonce(self):
        self.assertEqual(http_checker.problemes_csp({"script-src": ["'self'", "'unsafe-inline'", "'nonce-abc'"]}), [])

    def test_clickjacking_par_x_frame_options(self):
        controles = http_checker.analyser_en_tetes({"x-frame-options": "sameorigin"}, SEUILS)
        self.assertEqual(controles["anti_clickjacking"]["ratio"], 1.0)

    def test_referrer_dangereux(self):
        controles = http_checker.analyser_en_tetes({"referrer-policy": "unsafe-url"}, SEUILS)
        self.assertEqual(controles["referrer_policy"]["ratio"], 0.0)

    def test_fuites(self):
        controles = http_checker.analyser_fuites({"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2"})
        self.assertEqual(controles["server_sans_version"]["ratio"], 0.0)
        self.assertEqual(controles["pas_x_powered_by"]["ratio"], 0.0)
        controles = http_checker.analyser_fuites({"server": "cloudflare"})
        self.assertEqual(controles["server_sans_version"]["ratio"], 1.0)


class TestCookies(unittest.TestCase):
    def test_lecture(self):
        cookie = cookie_checker.lire_set_cookie("id=SECRET; Path=/; Secure; HttpOnly; SameSite=lax")
        self.assertEqual(cookie, {"nom": "id", "secure": True, "httponly": True, "samesite": "Lax"})
        self.assertNotIn("SECRET", str(cookie))          # la valeur n'est jamais conservée

    def test_prorata(self):
        _, controles = cookie_checker.analyser_cookies(["a=1; Secure; HttpOnly; SameSite=Strict", "b=2"])
        self.assertEqual(controles["cookie_secure"]["ratio"], 0.5)

    def test_samesite_none_non_conforme(self):
        _, controles = cookie_checker.analyser_cookies(["a=1; Secure; SameSite=None"])
        self.assertEqual(controles["cookie_samesite"]["ratio"], 0.0)

    def test_aucun_cookie(self):
        _, controles = cookie_checker.analyser_cookies([])
        self.assertTrue(all(c["ratio"] == 1.0 for c in controles.values()))


def fabriquer_certificat(nom="site.test", jours=200, cle=None, auto_signe=True):
    """Crée un vrai certificat X.509 en mémoire pour les tests."""
    cle = cle or ec.generate_private_key(ec.SECP256R1())
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    emetteur = sujet if auto_signe else x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Autorité Test"),
                                                   x509.NameAttribute(NameOID.COMMON_NAME, "AC Test")])
    maintenant = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(emetteur).public_key(cle.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(maintenant - timedelta(days=1)).not_valid_after(maintenant + timedelta(days=jours))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(nom), x509.DNSName("*." + nom)]), critical=False)
            .sign(cle, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.DER)


class TestTLS(unittest.TestCase):
    def test_nom_correspond(self):
        self.assertTrue(tls_checker.nom_correspond("a.site.test", ["*.site.test"]))
        self.assertFalse(tls_checker.nom_correspond("site.test", ["*.site.test"]))
        self.assertFalse(tls_checker.nom_correspond("a.b.site.test", ["*.site.test"]))

    def test_lecture_certificat(self):
        infos = tls_checker.decrire_certificat(fabriquer_certificat(), "www.site.test")
        self.assertEqual(infos["sujet"], "site.test")
        self.assertTrue(infos["auto_signe"])
        self.assertTrue(infos["nom_correspond"])
        self.assertEqual(infos["hachage"], "sha256")
        self.assertTrue(infos["type_cle"].startswith("ECDSA"))

    def test_cle_rsa_faible(self):
        petite = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        infos = tls_checker.decrire_certificat(fabriquer_certificat(cle=petite), "site.test")
        controles = tls_checker.controles_tls({"disponible": True, "verifie": True, "version": "TLSv1.3",
                                               "certificat": infos, "anciennes_versions": {}}, SEUILS)
        self.assertEqual(controles["cert_cle_signature"]["ratio"], 0.0)

    def test_expiration_proche(self):
        infos = tls_checker.decrire_certificat(fabriquer_certificat(jours=10), "site.test")
        controles = tls_checker.controles_tls({"disponible": True, "verifie": True, "version": "TLSv1.2",
                                               "certificat": infos,
                                               "anciennes_versions": {"TLS 1.0": True, "TLS 1.1": False}}, SEUILS)
        self.assertEqual(controles["cert_expiration"]["ratio"], 0.0)
        self.assertEqual(controles["tls13"]["ratio"], 0.0)
        self.assertEqual(controles["tls_obsoletes_refuses"]["ratio"], 0.0)

    def test_anciennes_versions_non_testables(self):
        controles = tls_checker.controles_tls({"disponible": True, "verifie": True, "version": "TLSv1.3",
                                               "certificat": None,
                                               "anciennes_versions": {"TLS 1.0": None, "TLS 1.1": None}}, SEUILS)
        self.assertIsNone(controles["tls_obsoletes_refuses"]["ratio"])


class TestScoring(unittest.TestCase):
    def resultat(self, ratio=1.0, **modifs):
        ids = [c["id"] for cat in BAREME["categories"] for c in cat["controles"]]
        base = {"statut": "ok", "https": True, "retrogradation": False,
                "controles": {i: {"ratio": ratio, "detail": ""} for i in ids}}
        base.update(modifs)
        return base

    def test_note_parfaite(self):
        score = scoring.noter(self.resultat(1.0), BAREME)
        self.assertEqual((score["note"], score["lettre"]), (100, "A+"))
        self.assertEqual(score["priorites"], [])

    def test_note_nulle(self):
        self.assertEqual(scoring.noter(self.resultat(0.0), BAREME)["lettre"], "F")

    def test_plafond_certificat(self):
        res = self.resultat(1.0)
        res["controles"]["cert_valide"]["ratio"] = 0.0
        score = scoring.noter(res, BAREME)
        self.assertEqual(score["note"], SEUILS["plafond_certificat_invalide"])
        self.assertIsNotNone(score["plafond"])

    def test_sans_https(self):
        self.assertEqual(scoring.noter(self.resultat(1.0, https=False), BAREME)["note"], 0)

    def test_non_applicable_exclu(self):
        res = self.resultat(1.0)
        res["controles"]["tls_obsoletes_refuses"]["ratio"] = None
        self.assertEqual(scoring.noter(res, BAREME)["note"], 100)

    def test_injoignable(self):
        self.assertIsNone(scoring.noter({"statut": "injoignable"}, BAREME)["note"])

    def test_bareme_totalise_100(self):
        total = sum(c["points"] for cat in BAREME["categories"] for c in cat["controles"])
        self.assertEqual(total, 100)

    def test_comparaison_historique(self):
        score = scoring.noter(self.resultat(1.0), BAREME)
        evolution = comparer(score, {"date": "2026-11-01", "note": 70, "lettre": "B", "echecs": ["nosniff"]})
        self.assertEqual(evolution["evolution"], 30)
        self.assertEqual(len(evolution["corriges"]), 1)


if __name__ == "__main__":
    unittest.main()
