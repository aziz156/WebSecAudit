"""
report/html_report.py — Rapport HTML comparatif (BF10).

Responsable : Saif (Étudiant 3).

Le rapport est un seul fichier HTML autonome : pas d'Internet nécessaire,
pas de bibliothèque externe, pas une seule ligne de JavaScript. Les blocs
dépliables utilisent la balise HTML <details>.

Sécurité du rapport lui-même (important !) : le rapport affiche des textes
qui viennent des sites audités (valeurs d'en-têtes, noms de cookies…). Un
site malveillant pourrait y glisser du code HTML/JavaScript pour attaquer la
personne qui lit le rapport (XSS). Deux protections :
  1. TOUT texte venant d'un site passe par html.escape() (fonction e()) :
     « <script> » devient « &lt;script&gt; », affiché mais jamais exécuté ;
  2. défense en profondeur : le rapport déclare sa propre Content-Security-Policy
     qui interdit tout script. Même si un échappement était oublié, rien ne
     pourrait s'exécuter. On applique à notre rapport ce qu'on conseille aux sites.
"""
from __future__ import annotations

import html
import math
from pathlib import Path

COULEUR_LETTRE = {"A+": "#10b981", "A": "#22c55e", "B": "#84cc16", "C": "#eab308",
                  "D": "#f97316", "F": "#ef4444"}
ICONE = {"ok": ("✓", "ok"), "partiel": ("◐", "partiel"), "echec": ("✗", "echec"), "na": ("–", "na")}


def date_lisible(iso: str | None) -> str:
    """« 2026-11-26T21:33:28 » → « 2026-11-26 à 21:33 »"""
    return (iso or "")[:16].replace("T", " à ")


def e(texte) -> str:
    """Échappe un texte pour l'insérer sans danger dans du HTML."""
    return html.escape("" if texte is None else str(texte), quote=True)


def couleur_pourcentage(pct: int | None) -> str:
    """0 % → rouge, 50 % → orange, 100 % → vert (teinte HSL de 0 à 130)."""
    if pct is None:
        return "#334155"
    return f"hsl({round(pct * 1.3)}, 70%, 42%)"


def jauge(note: int | None, lettre: str | None, taille: int = 64) -> str:
    """Anneau de progression en SVG : la longueur du trait coloré = la note."""
    if note is None:
        return f'<div class="jauge vide" style="width:{taille}px;height:{taille}px">—</div>'
    rayon = 26
    circonference = 2 * math.pi * rayon
    couleur = COULEUR_LETTRE.get(lettre, "#64748b")
    return (f'<svg class="jauge" viewBox="0 0 64 64" width="{taille}" height="{taille}" '
            f'role="img" aria-label="Note {note} sur 100">'
            f'<circle cx="32" cy="32" r="{rayon}" class="jauge-fond"/>'
            f'<circle cx="32" cy="32" r="{rayon}" class="jauge-valeur" stroke="{couleur}" '
            f'stroke-dasharray="{circonference * note / 100:.1f} {circonference:.1f}" '
            f'transform="rotate(-90 32 32)"/>'
            f'<text x="32" y="38" text-anchor="middle">{note}</text></svg>')


def pastille(lettre: str | None) -> str:
    if not lettre:
        return '<span class="pastille" style="--c:#475569">—</span>'
    return f'<span class="pastille" style="--c:{COULEUR_LETTRE.get(lettre, "#64748b")}">{e(lettre)}</span>'


def _ancre(site: dict) -> str:
    res = site["resultat"]
    return "site-" + "".join(ch if ch.isalnum() else "-" for ch in f"{res['nom']}-{res['port']}")


# ───────────────────────────── Sections ────────────────────────────────

def _statistiques(sites: list[dict]) -> str:
    notes = [s for s in sites if s["score"]["note"] is not None]
    moyenne = round(sum(s["score"]["note"] for s in notes) / len(notes)) if notes else None
    meilleur = max(notes, key=lambda s: s["score"]["note"]) if notes else None
    a_risque = sum(1 for s in notes if s["score"]["lettre"] in ("D", "F"))
    injoignables = len(sites) - len(notes)

    def carte(titre, valeur, sous_titre, accent="var(--accent)"):
        return (f'<div class="stat" style="--a:{accent}"><div class="stat-titre">{titre}</div>'
                f'<div class="stat-valeur">{valeur}</div><div class="stat-sous">{sous_titre}</div></div>')

    return "".join([
        carte("Sites audités", len(sites), f"{injoignables} injoignable(s)" if injoignables else "tous joignables"),
        carte("Note moyenne", f"{moyenne}<small>/100</small>" if moyenne is not None else "—",
              "sur les sites joignables", "var(--accent2)"),
        carte("Meilleur site", e(meilleur["resultat"]["nom"]) if meilleur else "—",
              f"{meilleur['score']['note']}/100 · {e(meilleur['score']['lettre'])}" if meilleur else "", "#10b981"),
        carte("Sites à risque", a_risque, "note D ou F", "#ef4444"),
    ])


def _classement(sites: list[dict]) -> str:
    lignes = []
    for rang, site in enumerate(sites, start=1):
        res, score = site["resultat"], site["score"]
        barres = "".join(
            f'<div class="mini" title="{e(c["nom"])} : {c["pourcentage"] if c["pourcentage"] is not None else "n/a"} %">'
            f'<span class="mini-nom">{e(c["nom"])}</span>'
            f'<span class="mini-piste"><span style="width:{c["pourcentage"] or 0}%;'
            f'background:{couleur_pourcentage(c["pourcentage"])}"></span></span></div>'
            for c in score["categories"])
        bloc_barres = f'<span class="minis">{barres}</span>'
        if res["statut"] != "ok":
            bloc_barres = f'<span class="erreur-ligne">{e(res["erreur"] or res["statut"])}</span>'
        evolution = ""
        if site.get("evolution"):
            delta = site["evolution"]["evolution"]
            classe = "hausse" if delta > 0 else "baisse" if delta < 0 else "stable"
            evolution = f'<span class="evo {classe}">{delta:+d}</span>'
        url_finale = res.get("http", {}).get("url_finale") or res["url"]
        lignes.append(f"""
        <a class="ligne" href="#{_ancre(site)}">
          <span class="rang">{rang}</span>
          <span class="site-nom"><strong>{e(res['nom'])}</strong><small>{e(url_finale)}</small></span>
          {jauge(score['note'], score['lettre'], 56)}
          {pastille(score['lettre'])}
          {bloc_barres}
          {evolution}
        </a>""")
    return "".join(lignes)


def _carte_thermique(sites: list[dict], bareme: dict) -> str:
    entetes = "".join(f"<th>{e(c['nom'])}</th>" for c in bareme["categories"])
    lignes = []
    for site in sites:
        res, score = site["resultat"], site["score"]
        if score["note"] is None:
            cellules = f'<td colspan="{len(bareme["categories"]) + 1}" class="na">injoignable</td>'
        else:
            cellules = "".join(
                f'<td style="background:{couleur_pourcentage(c["pourcentage"])}">'
                f'{c["pourcentage"] if c["pourcentage"] is not None else "n/a"}'
                f'{" %" if c["pourcentage"] is not None else ""}</td>'
                for c in score["categories"])
            cellules += f'<td class="total">{score["note"]} {pastille(score["lettre"])}</td>'
        lignes.append(f'<tr><th scope="row">{e(res["nom"])}</th>{cellules}</tr>')
    return (f'<div class="tableau-defile"><table class="thermique"><thead><tr><th>Site</th>{entetes}'
            f'<th>Note</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>')


def _panneau_tls(res: dict) -> str:
    tls = res.get("tls") or {}
    if not tls:
        return '<p class="muet">Pas d\'analyse TLS (pas de HTTPS).</p>'
    if not tls.get("disponible"):
        return f'<p class="muet">{e(tls.get("erreur"))}</p>'
    cert = tls.get("certificat") or {}
    anciennes = tls.get("anciennes_versions") or {}
    etat = {True: '<b class="echec">acceptée</b>', False: '<b class="ok">refusée</b>',
            None: '<span class="muet">non testable</span>'}
    lignes = [
        ("Hôte analysé", e(tls.get("hote"))),
        ("Validité", '<b class="ok">reconnu</b>' if tls.get("verifie")
         else f'<b class="echec">refusé</b> — {e(tls.get("erreur_verification"))}'),
        ("Sujet", e(cert.get("sujet"))),
        ("Émetteur", e(cert.get("emetteur")) + (f' <span class="muet">({e(cert.get("emetteur_cn"))})</span>'
                                                 if cert.get("emetteur_cn") else "")),
        ("Période", f'{e(cert.get("debut"))} → {e(cert.get("fin"))} '
                    f'<span class="muet">({e(cert.get("jours_restants"))} j restants)</span>'),
        ("Noms couverts", e(", ".join(cert.get("noms", [])[:6]))
         + (f' <span class="muet">+{cert["nb_noms"] - 6}</span>' if cert.get("nb_noms", 0) > 6 else "")),
        ("Clé / signature", f'{e(cert.get("type_cle"))} {e(cert.get("bits"))} bits · {e(str(cert.get("hachage", "")).upper())}'),
        ("Auto-signé", "oui" if cert.get("auto_signe") else "non"),
        ("Version négociée", e(tls.get("version"))),
        ("Chiffrement", f'<code>{e(tls.get("chiffrement"))}</code>'),
    ] + [(f"{e(v)}", etat[r]) for v, r in anciennes.items()]
    return "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in lignes) + "</dl>"


def _panneau_redirections(res: dict) -> str:
    morceaux = []
    for titre, chaine in (("http:// →", res.get("redirection", {}).get("chaine", [])),
                          ("https:// →", res.get("http", {}).get("chaine", []))):
        if not chaine:
            continue
        etapes = "".join(f'<li><span class="code">{e(etape["code"] or "→")}</span>{e(etape["url"])}</li>'
                         for etape in chaine)
        morceaux.append(f'<h5>{titre}</h5><ol class="chaine">{etapes}</ol>')
    if res.get("autre_domaine"):
        morceaux.append(f'<p class="note-info">Redirection vers un autre domaine : <b>{e(res["autre_domaine"])}</b></p>')
    return "".join(morceaux) or '<p class="muet">Aucune redirection.</p>'


def _panneau_en_tetes(res: dict) -> str:
    absent = '<span class="muet">absent</span>'
    lignes = "".join(
        f'<dt>{e(nom)}</dt><dd>{"<code>" + e(valeur) + "</code>" if valeur else absent}</dd>'
        for nom, valeur in (res.get("en_tetes") or {}).items())
    return f"<dl class='en-tetes'>{lignes}</dl>"


def _panneau_cookies(res: dict) -> str:
    cookies = res.get("cookies") or []
    if not cookies:
        return '<p class="muet">Aucun cookie déposé.</p>'
    oui_non = lambda v: '<b class="ok">✓</b>' if v else '<b class="echec">✗</b>'
    lignes = "".join(
        f'<tr><td><code>{e(c["nom"])}</code></td><td>{oui_non(c["secure"])}</td><td>{oui_non(c["httponly"])}</td>'
        f'<td>{e(c["samesite"]) if c["samesite"] else "<b class=echec>✗</b>"}</td></tr>' for c in cookies)
    return ('<table class="cookies"><thead><tr><th>Nom (valeur non conservée)</th><th>Secure</th>'
            f'<th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>{lignes}</tbody></table>')


def _points(controle: dict) -> str:
    if controle["statut"] == "na":
        return "n/a"
    return f"{controle['points']:g}/{controle['max']}"


def _detail_site(site: dict) -> str:
    res, score = site["resultat"], site["score"]
    entete = (f'<summary>{jauge(score["note"], score["lettre"], 44)}<span class="site-nom">'
              f'<strong>{e(res["nom"])}</strong><small>{e(res["url"])}</small></span>'
              f'{pastille(score["lettre"])}<span class="chevron">⌄</span></summary>')
    if res["statut"] != "ok":
        return (f'<details class="site" id="{_ancre(site)}">{entete}<div class="corps">'
                f'<p class="alerte">Audit impossible : {e(res["erreur"])}</p></div></details>')

    blocs = []
    if score["plafond"]:
        blocs.append(f'<p class="alerte">⚠ {e(score["plafond"])}</p>')
    evolution = site.get("evolution")
    if evolution:
        corriges = "".join(f"<li>{e(t)}</li>" for t in evolution["corriges"]) or "<li class='muet'>aucun</li>"
        nouveaux = "".join(f"<li>{e(t)}</li>" for t in evolution["nouveaux"]) or "<li class='muet'>aucun</li>"
        blocs.append(f'<div class="evolution"><b>Depuis l\'audit du {e(date_lisible(evolution["date_precedente"]))}</b> : '
                     f'{e(evolution["note_precedente"])} → {score["note"]} ({evolution["evolution"]:+d})'
                     f'<div class="deux"><div><h5>Corrigé</h5><ul>{corriges}</ul></div>'
                     f'<div><h5>Nouveau problème</h5><ul>{nouveaux}</ul></div></div></div>')

    if score["priorites"]:
        items = "".join(
            f'<li><div class="prio-titre"><span>{e(p["titre"])}</span>'
            f'<span class="perte">−{p["max"] - p["points"]:g} pts</span></div>'
            f'<div class="prio-detail">{e(p["detail"])}</div>'
            f'<div class="prio-reco">→ {e(p["recommandation"])}</div></li>'
            for p in score["priorites"][:5])
        blocs.append(f'<h4>Priorités de correction</h4><ol class="priorites">{items}</ol>')
    else:
        blocs.append('<p class="bravo">Aucun point perdu : configuration exemplaire.</p>')

    groupes = []
    for categorie in score["categories"]:
        lignes = "".join(
            f'<tr><td class="icone {ICONE[c["statut"]][1]}">{ICONE[c["statut"]][0]}</td>'
            f'<td><b>{e(c["titre"])}</b><div class="muet">{e(c["detail"])}</div></td>'
            f'<td class="pts">{_points(c)}</td></tr>'
            for c in score["controles"] if c["categorie"] == categorie["nom"])
        pct = categorie["pourcentage"]
        groupes.append(f'<div class="groupe"><h5>{e(categorie["nom"])}'
                       f'<span style="color:{couleur_pourcentage(pct)}">{pct if pct is not None else "n/a"}'
                       f'{" %" if pct is not None else ""}</span></h5><table class="controles">{lignes}</table></div>')
    blocs.append(f'<h4>Tous les contrôles</h4><div class="groupes">{"".join(groupes)}</div>')

    blocs.append(f"""<div class="panneaux">
      <section><h4>Certificat et TLS</h4>{_panneau_tls(res)}</section>
      <section><h4>Redirections</h4>{_panneau_redirections(res)}</section>
      <section><h4>En-têtes de sécurité reçus</h4>{_panneau_en_tetes(res)}</section>
      <section><h4>Cookies</h4>{_panneau_cookies(res)}</section></div>""")

    return (f'<details class="site" id="{_ancre(site)}">{entete}<div class="corps">{"".join(blocs)}'
            f'<p class="muet petit">Audité le {e(date_lisible(res["date"]))} en {e(res["duree"])} s</p></div></details>')


def _methodologie(bareme: dict) -> str:
    lignes = []
    for categorie in bareme["categories"]:
        total = sum(c["points"] for c in categorie["controles"])
        for i, controle in enumerate(categorie["controles"]):
            cellule_cat = (f'<td rowspan="{len(categorie["controles"])}" class="cat">'
                           f'{e(categorie["nom"])}<small>{total:g} pts</small></td>') if i == 0 else ""
            lignes.append(f'<tr>{cellule_cat}<td>{e(controle["titre"])}</td>'
                          f'<td class="pts">{controle["points"]:g}</td><td class="muet">{e(controle["pourquoi"])}</td></tr>')
    seuils = bareme["seuils"]
    lettres = " · ".join(f"{e(l)} ≥ {s}" for l, s in bareme["lettres"])
    return f"""
    <div class="tableau-defile"><table class="bareme"><thead><tr><th>Catégorie</th><th>Contrôle</th><th>Points</th>
    <th>Pourquoi c'est important</th></tr></thead><tbody>{"".join(lignes)}</tbody></table></div>
    <ul class="regles">
      <li><b>Plafonds :</b> site sans HTTPS → 0 ; certificat invalide → note plafonnée à {seuils['plafond_certificat_invalide']}/100.</li>
      <li><b>Cookies :</b> points au prorata des cookies conformes ; aucun cookie → tous les points.</li>
      <li><b>Non applicable :</b> un contrôle impossible à réaliser est retiré du calcul au lieu d'être pénalisé.</li>
      <li><b>Lettres :</b> {lettres}.</li>
      <li><b>Cadre éthique :</b> uniquement des requêtes GET ordinaires, comme un navigateur ; aucune attaque, aucun payload ;
          le corps des pages n'est pas téléchargé et la valeur des cookies n'est jamais conservée.</li>
    </ul>"""


# ───────────────────────────── Assemblage ──────────────────────────────

def generer(sites: list[dict], chemin: Path, bareme: dict, meta: dict) -> Path:
    page = MODELE.format(
        css=CSS,
        version=e(meta["version"]),
        date=e(meta["date"]),
        nb=len(sites),
        duree=e(meta["duree"]),
        stats=_statistiques(sites),
        classement=_classement(sites),
        thermique=_carte_thermique(sites, bareme),
        details="".join(_detail_site(s) for s in sites),
        methodologie=_methodologie(bareme),
    )
    chemin.write_text(page, encoding="utf-8")
    return chemin


MODELE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>WebSecAudit — Rapport du {date}</title>
<style>{css}</style>
</head>
<body>
<header class="hero">
  <div class="conteneur">
    <div class="marque"><span class="logo">◆</span> WebSecAudit <span class="version">v{version}</span></div>
    <h1>Rapport d'audit de configuration de sécurité</h1>
    <p class="sous-titre">Généré le {date} · {nb} site(s) analysé(s) en {duree} s · audit passif, aucune attaque</p>
    <div class="stats">{stats}</div>
  </div>
</header>
<main class="conteneur">
  <section><h2><span class="num">01</span> Classement</h2><div class="classement">{classement}</div></section>
  <section><h2><span class="num">02</span> Comparatif par catégorie</h2>{thermique}</section>
  <section><h2><span class="num">03</span> Détail par site</h2>
    <p class="muet">Cliquez sur un site pour voir ses priorités de correction et tous ses contrôles.</p>{details}</section>
  <section><h2><span class="num">04</span> Méthodologie et barème</h2>{methodologie}</section>
</main>
<footer class="conteneur">WebSecAudit · Projet Python pour la cybersécurité · TEK-UP · Rana, Aziz, Saif</footer>
</body>
</html>"""

CSS = """
:root{--fond:#070b16;--panneau:#0e1526;--panneau2:#121b31;--ligne:#1e2a45;--texte:#e6eaf2;--muet:#8a97b1;
--accent:#22d3ee;--accent2:#a78bfa;--ok:#22c55e;--partiel:#eab308;--echec:#ef4444;--rayon:14px}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--fond);color:var(--texte);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.conteneur{max-width:1180px;margin:0 auto;padding:0 24px}
a{color:inherit;text-decoration:none}
code{font:12.5px/1.4 ui-monospace,"Cascadia Code",Consolas,monospace;background:#0a1020;border:1px solid var(--ligne);
padding:1px 6px;border-radius:6px;word-break:break-all}
.muet{color:var(--muet)}.petit{font-size:12.5px}
.hero{background:radial-gradient(1200px 400px at 10% -10%,rgba(34,211,238,.18),transparent 60%),
radial-gradient(900px 380px at 95% 0%,rgba(167,139,250,.18),transparent 60%);border-bottom:1px solid var(--ligne);padding:40px 0 34px}
.marque{font-weight:700;letter-spacing:.3px;color:var(--accent);display:flex;align-items:center;gap:8px}
.logo{display:inline-grid;place-items:center;width:28px;height:28px;border-radius:8px;
background:linear-gradient(135deg,var(--accent),var(--accent2));color:#071018;font-size:14px}
.version{font-size:12px;color:var(--muet);font-weight:500;border:1px solid var(--ligne);padding:1px 8px;border-radius:99px}
h1{font-size:clamp(26px,3.4vw,38px);line-height:1.15;margin:14px 0 6px;letter-spacing:-.5px}
.sous-titre{color:var(--muet);margin:0 0 26px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.stat{background:linear-gradient(180deg,var(--panneau2),var(--panneau));border:1px solid var(--ligne);border-radius:var(--rayon);
padding:16px 18px;position:relative;overflow:hidden}
.stat:before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:var(--a)}
.stat-titre{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--muet)}
.stat-valeur{font-size:28px;font-weight:700;margin:4px 0 2px;word-break:break-word}
.stat-valeur small{font-size:14px;color:var(--muet);font-weight:500}
.stat-sous{font-size:12.5px;color:var(--muet)}
section{margin:42px 0}
h2{font-size:21px;margin:0 0 16px;display:flex;align-items:center;gap:12px}
.num{font-size:12px;color:var(--accent);border:1px solid var(--ligne);border-radius:8px;padding:3px 8px;font-weight:600}
h4{margin:22px 0 10px;font-size:15px}
h5{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--muet);
display:flex;justify-content:space-between}
.classement{display:flex;flex-direction:column;gap:10px}
.ligne{display:grid;grid-template-columns:34px minmax(180px,1.3fr) 56px 46px minmax(260px,2fr) 54px;align-items:center;gap:16px;
background:var(--panneau);border:1px solid var(--ligne);border-radius:var(--rayon);padding:12px 18px;transition:border-color .15s,transform .15s}
.ligne:hover{border-color:#2f3f66;transform:translateY(-1px)}
.rang{font-weight:700;color:var(--muet);font-size:18px;text-align:center}
.site-nom{display:flex;flex-direction:column;min-width:0}
.site-nom strong{font-size:15.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.site-nom small{color:var(--muet);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.jauge-fond{fill:none;stroke:#1b2640;stroke-width:6}
.jauge-valeur{fill:none;stroke-width:6;stroke-linecap:round}
.jauge text{fill:var(--texte);font-weight:700;font-size:17px}
.jauge.vide{display:grid;place-items:center;border:2px dashed var(--ligne);border-radius:50%;color:var(--muet)}
.pastille{display:inline-grid;place-items:center;min-width:40px;height:30px;padding:0 8px;border-radius:9px;font-weight:800;
color:var(--c);background:color-mix(in srgb,var(--c) 16%,transparent);border:1px solid color-mix(in srgb,var(--c) 45%,transparent)}
.minis{display:grid;grid-template-columns:repeat(5,1fr);gap:8px}
.mini{display:flex;flex-direction:column;gap:4px;min-width:0}
.mini-nom{font-size:10.5px;color:var(--muet);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mini-piste{height:6px;background:#1b2640;border-radius:99px;overflow:hidden}
.mini-piste span{display:block;height:100%;border-radius:99px}
.erreur-ligne{color:#fca5a5;font-size:13px}
.evo{font-weight:700;font-size:13px;padding:3px 8px;border-radius:8px;text-align:center}
.evo.hausse{color:#4ade80;background:rgba(34,197,94,.12)}.evo.baisse{color:#f87171;background:rgba(239,68,68,.12)}
.evo.stable{color:var(--muet);background:#141d33}
.tableau-defile{overflow-x:auto;border:1px solid var(--ligne);border-radius:var(--rayon)}
table{border-collapse:collapse;width:100%}
.thermique th,.thermique td{padding:11px 14px;border-bottom:1px solid var(--ligne);text-align:center;white-space:nowrap}
.thermique thead th{font-size:12px;color:var(--muet);text-transform:uppercase;letter-spacing:.6px;background:var(--panneau2)}
.thermique tbody th{text-align:left;background:var(--panneau)}
.thermique td{font-weight:700;color:#fff}
.thermique td.total{background:var(--panneau);color:var(--texte)}
.thermique td.na{color:var(--muet);font-weight:500;background:var(--panneau)}
details.site{background:var(--panneau);border:1px solid var(--ligne);border-radius:var(--rayon);margin:10px 0;overflow:hidden}
details.site[open]{border-color:#2f3f66}
summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:44px 1fr auto 20px;gap:14px;align-items:center;padding:12px 18px}
summary::-webkit-details-marker{display:none}
.chevron{color:var(--muet);transition:transform .2s;font-size:18px}
details[open] .chevron{transform:rotate(180deg)}
.corps{padding:4px 22px 22px;border-top:1px solid var(--ligne)}
.alerte{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.35);color:#fecaca;padding:10px 14px;border-radius:10px}
.bravo{background:rgba(34,197,94,.1);border:1px solid rgba(34,197,94,.35);color:#bbf7d0;padding:10px 14px;border-radius:10px}
.note-info{color:#a5f3fc;font-size:13px}
.evolution{background:var(--panneau2);border:1px solid var(--ligne);border-radius:10px;padding:12px 14px;margin:12px 0}
.deux{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:10px}
.deux ul{margin:0;padding-left:18px}
.priorites{margin:0;padding-left:22px;display:flex;flex-direction:column;gap:10px}
.priorites li::marker{color:var(--accent);font-weight:700}
.prio-titre{display:flex;justify-content:space-between;gap:12px;font-weight:600}
.perte{color:#fca5a5;white-space:nowrap;font-size:13px}
.prio-detail{color:var(--muet);font-size:13.5px}
.prio-reco{color:#a5f3fc;font-size:13.5px}
.groupes{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:14px}
.groupe{background:var(--panneau2);border:1px solid var(--ligne);border-radius:12px;padding:14px}
.controles td{padding:7px 6px;border-top:1px solid var(--ligne);vertical-align:top;font-size:13.5px}
.controles tr:first-child td{border-top:0}
.controles .muet{font-size:12.5px;word-break:break-word}
.icone{width:22px;font-weight:800;text-align:center}
.ok{color:var(--ok)}.partiel{color:var(--partiel)}.echec{color:var(--echec)}.na{color:var(--muet)}
.pts{text-align:right;white-space:nowrap;color:var(--muet);font-variant-numeric:tabular-nums}
.panneaux{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:14px;margin-top:8px}
.panneaux section{margin:0;background:var(--panneau2);border:1px solid var(--ligne);border-radius:12px;padding:4px 16px 14px}
dl{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;margin:0;font-size:13.5px}
dt{color:var(--muet)}dd{margin:0;word-break:break-word}
.en-tetes{grid-template-columns:1fr;gap:2px}.en-tetes dt{font-size:12px;margin-top:6px}
.chaine{margin:0 0 10px;padding-left:18px;font-size:13px}
.chaine li{margin:4px 0;word-break:break-all}
.code{display:inline-block;min-width:34px;font-weight:700;color:var(--accent2);margin-right:6px}
.cookies th,.cookies td{padding:6px 8px;border-bottom:1px solid var(--ligne);font-size:13px;text-align:center}
.cookies th:first-child,.cookies td:first-child{text-align:left}
.cookies th{color:var(--muet);font-weight:600}
.bareme th,.bareme td{padding:9px 12px;border-bottom:1px solid var(--ligne);text-align:left;vertical-align:top;font-size:13.5px}
.bareme thead th{background:var(--panneau2);color:var(--muet);font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.bareme .cat{font-weight:700;background:var(--panneau);border-right:1px solid var(--ligne)}
.bareme .cat small{display:block;color:var(--accent);font-weight:600}
.bareme .pts{text-align:center;font-weight:700;color:var(--texte)}
.regles{color:var(--muet);font-size:13.5px;padding-left:18px}
.regles b{color:var(--texte)}
footer{color:var(--muet);font-size:12.5px;padding:30px 24px 50px;border-top:1px solid var(--ligne)}
@media (max-width:900px){.ligne{grid-template-columns:28px 1fr 56px 46px}.minis,.evo{grid-column:1/-1}
.minis{grid-template-columns:repeat(3,1fr)}.deux{grid-template-columns:1fr}}
@media print{body{background:#fff;color:#111}.hero{background:none}details.site{break-inside:avoid}
.stat,.ligne,details.site,.groupe,.panneaux section{background:#fff;border-color:#ccc}}
"""
