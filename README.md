# WebSecAudit

**Auditeur passif de configuration de sécurité des sites web, écrit en Python.**

WebSecAudit analyse une liste de sites web et note leur configuration de sécurité : redirection HTTPS, en-têtes de sécurité HTTP, cookies, certificat X.509 et configuration TLS. Pour chaque site, il calcule une note sur 100 et une lettre (A+ à F), puis produit un rapport comparatif avec des recommandations de correction classées par priorité.

L'outil est **strictement passif** : il n'envoie que des requêtes GET ordinaires, comme un navigateur. Aucune attaque, aucun payload, aucun scan de ports.

> Mini-projet du module « Python pour la cybersécurité » — TEK-UP, cycle ingénieur, AU 2026/2027.
> Sujet n° 10 : Auditeur de configuration de sécurité des sites web.

![Aperçu du rapport HTML](docs/apercu_rapport.png)

---

## Fonctionnalités

| Contrôle | Ce qui est vérifié |
|---|---|
| **Redirection HTTPS** | `http://` redirige vers `https://` ; chaîne de redirections suivie (5 au maximum) ; redirection vers un autre domaine signalée |
| **En-têtes de sécurité** | `Strict-Transport-Security` (durée, `includeSubDomains`), `Content-Security-Policy` (présence et sources dangereuses), `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` |
| **Fuite d'informations** | `Server` avec numéro de version, `X-Powered-By`, `X-AspNet-Version` |
| **Cookies** | Attributs `Secure`, `HttpOnly`, `SameSite` de chaque cookie (la valeur n'est jamais conservée) |
| **Certificat X.509** | Chaîne de confiance, correspondance du nom, dates, jours restants, auto-signé, émetteur, taille de clé, algorithme de signature |
| **Configuration TLS** | Version négociée, prise en charge de TLS 1.3, refus de TLS 1.0 et 1.1, suite de chiffrement |

Et aussi :

- **Note justifiée** : chaque point perdu est expliqué et accompagné d'une recommandation concrète.
- **Barème configurable** : `config/bareme.json`, modifiable sans toucher au code.
- **Audit parallèle** : plusieurs sites audités en même temps (`concurrent.futures`).
- **Robuste** : un site injoignable (DNS, délai, refus, erreur TLS) n'arrête jamais l'audit des autres.
- **Rapports** : terminal coloré, rapport HTML autonome, export JSON et CSV (compatible Excel).
- **Historique** : chaque audit est enregistré (SQLite) et comparé au précédent : évolution de la note, problèmes corrigés ou apparus.

## Installation

Prérequis : Python 3.10 ou plus récent.

```bash
git clone https://github.com/aziz156/WebSecAudit.git
cd WebSecAudit
python -m venv venv
venv\Scripts\activate            # Windows (PowerShell : venv\Scripts\Activate.ps1)
source venv/bin/activate         # Linux / macOS
python -m pip install -r requirements.txt
```

## Utilisation

```bash
python main.py google.com github.com          # quelques sites
python main.py -f sites.txt                   # une liste dans un fichier
python main.py -f sites.txt -w 10 -t 8        # 10 sites en parallèle, délai de 8 s
python main.py -f sites.txt --formats html    # seulement le rapport HTML
python main.py --help                         # toutes les options
```

| Option | Rôle | Défaut |
|---|---|---|
| `-f`, `--fichier` | Fichier texte, un site par ligne (`#` pour les commentaires) | — |
| `-w`, `--workers` | Nombre de sites audités en même temps (1 à 32) | 8 |
| `-t`, `--timeout` | Délai d'attente par connexion, en secondes (1 à 60) | 10 |
| `-o`, `--sortie` | Dossier des rapports | `rapports/` |
| `--formats` | `html`, `json`, `csv` (séparés par des virgules) | les trois |
| `--bareme` | Fichier de barème | `config/bareme.json` |
| `--rapide` | Ne pas tester TLS 1.0 / 1.1 | — |
| `--sans-historique` | Ne pas enregistrer ni comparer | — |
| `--sans-couleur` | Terminal sans couleurs | — |

Exemple de sortie dans le terminal :

```
  ◆ WebSecAudit 1.0.0 — audit passif de configuration de sécurité web
  ────────────────────────────────────────────────────────────────
  › 3 site(s) à auditer · 8 en parallèle · délai 10 s

  [1/3] ✓ site-a.exemple                      94/100  A   0.8 s
  [2/3] ✗ site-b.exemple                      Nom de domaine introuvable (échec DNS)
  [3/3] ✓ site-c.exemple                      20/100  F   1.1 s

  CLASSEMENT
   1. site-a.exemple                 ███████████████████░  94  A
   2. site-c.exemple                 ████░░░░░░░░░░░░░░░░  20  F
      ⚠ Certificat invalide : note plafonnée à 20/100
   3. site-b.exemple                 injoignable
```

![Détail d'un site dans le rapport](docs/apercu_detail.png)

## Barème (100 points)

| Catégorie | Points | Contrôles |
|---|---|---|
| Certificat et TLS | 35 | certificat valide (15), expiration > 30 jours (3), clé et signature robustes (4), TLS 1.3 (5), TLS 1.0/1.1 refusés (8) |
| Redirection et HSTS | 15 | redirection HTTPS (5), HSTS présent (5), HSTS ≥ 6 mois + includeSubDomains (5) |
| En-têtes de sécurité | 30 | CSP présente (8), CSP stricte (4), anti-clickjacking (6), nosniff (5), Referrer-Policy (4), Permissions-Policy (3) |
| Cookies | 15 | Secure (6), HttpOnly (5), SameSite (4), au prorata des cookies conformes |
| Fuite d'informations | 5 | Server sans version (3), pas de X-Powered-By (2) |

**Règles complémentaires :**

- **Plafonds :** un site sans HTTPS reçoit 0, et un certificat invalide plafonne la note à 20/100. De bons en-têtes ne compensent pas un HTTPS qui n'authentifie plus le serveur.
- **Contrôles non applicables :** un contrôle impossible à réaliser (par exemple TLS 1.0 si l'OpenSSL local ne le propose plus) est retiré du calcul au lieu d'être pénalisé.
- **Lettres :** A+ ≥ 95 · A ≥ 85 · B ≥ 70 · C ≥ 55 · D ≥ 40 · F < 40.

Le barème s'appuie sur l'OWASP Secure Headers Project, Mozilla Observatory, les recommandations TLS de Mozilla et SSL Labs.

## Architecture

```
WebSecAudit/
├── main.py                  Point d'entrée : arguments, parallélisme, enchaînement
├── config/bareme.json       Barème de notation (100 points)
├── audit/
│   ├── cibles.py            Lecture et normalisation des sites (BF1)
│   ├── auditeur.py          Audit complet d'un site : enchaîne tous les contrôles
│   ├── http_checker.py      Redirections, en-têtes, fuites, erreurs réseau (BF2-4, BF11)
│   ├── cookie_checker.py    Attributs des cookies (BF5)
│   ├── tls_checker.py       Certificat X.509 et versions TLS (BF6-7)
│   ├── scoring.py           Note, lettre, plafonds, priorités (BF8)
│   └── historique.py        Historique SQLite et comparaison (BF12)
├── report/
│   ├── console.py           Affichage coloré dans le terminal
│   ├── html_report.py       Rapport HTML autonome
│   └── export.py            Exports JSON et CSV
├── tests/test_analyses.py   31 tests unitaires (sans Internet)
└── sites.txt                Exemple de liste de sites
```

Le programme se déroule ainsi :

```
main.py ─► cibles.py ─► ThreadPoolExecutor ─┬─► auditeur.py ─┬─► http_checker.py ─► cookie_checker.py
                                            │   (1 par site) └─► tls_checker.py
                                            └─► scoring.py ─► historique.py ─► report/ (console, HTML, JSON, CSV)
```

Les modules d'audit **mesurent** (chaque contrôle donne un ratio entre 0 et 1). `scoring.py` **juge** en appliquant le barème. Les fonctions d'analyse ne font aucune requête réseau : on peut donc les tester hors ligne.

## Sécurité et éthique

- **Requêtes passives uniquement** (GET), User-Agent identifiable, corps des pages jamais téléchargé.
- **Vie privée :** la valeur des cookies n'est jamais lue ni enregistrée, seulement leur nom et leurs attributs.
- **Vérification TLS activée par défaut.** La connexion sans vérification sert uniquement à lire un certificat refusé, pour expliquer pourquoi il l'est.
- **Rapport protégé contre le XSS :** tout texte venant d'un site est échappé (`html.escape`). Le rapport déclare aussi sa propre Content-Security-Policy, qui interdit tout script.
- **SQL paramétré :** l'historique utilise des requêtes `?`, ce qui rend toute injection SQL impossible.
- **Cibles de test :** n'auditez que des sites publics ou les vôtres. Les sous-domaines de [badssl.com](https://badssl.com) sont faits pour tester les erreurs de certificat.

## Tests

```bash
python -m unittest -v
```

Les 31 tests couvrent la normalisation des sites, l'analyse des en-têtes, les cookies, la lecture de certificats générés à la volée, le barème et l'historique.

## Limites connues

- Le test de TLS 1.0 / 1.1 dépend de l'OpenSSL local. S'il ne peut plus proposer ces versions, le contrôle est marqué « non testable » et retiré du calcul.
- Seule la page d'accueil (ou l'URL donnée) est analysée, pas toutes les pages du site.
- La révocation des certificats (OCSP / CRL) n'est pas vérifiée.

## Équipe

| Membre | Responsabilité |
|---|---|
| **Rana** | Certificat X.509 et configuration TLS (`tls_checker.py`) |
| **Aziz** | Requêtes HTTP, redirections, en-têtes, cookies (`http_checker.py`, `cookie_checker.py`) |
| **Saif** | Ligne de commande, parallélisme, notation, historique et rapports (`main.py`, `scoring.py`, `report/`) |
