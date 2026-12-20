"""Genereert docs/fase2-bronnen.md uit de actuele configuratie (pipeline/sources.json), de status van de laatste echte run
(status.json) en, als die bestaat, de monitoring (source-health.json). Zo kan de documentatie niet afwijken van de configuratie.
Gebruik: make_source_doc.py <data-map met status.json> [uitvoerbestand]"""
import collections, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def classify(s, row, h):
    """(klasse, bewijs) voor één bron. Bewijs: wat er daadwerkelijk is vastgesteld."""
    v = s.get("validation", "")
    if s["type"] == "manual":
        return "handmatig (bewust niet gekoppeld)", "geen feed"
    if s["type"] == "search":
        return "alleen zoekactie (inactief zonder API-sleutel)", "geen feed"
    if not s.get("enabled", True):
        return "uitgeschakeld", "configuratie"
    if v == "geblokkeerd":
        return "niet toegankelijk (403, niet omzeild)", "echte run: 403"
    if v == "geen-feed":
        return "geen feed beschikbaar", "bron biedt geen feed"
    if v == "indirect":
        return "nieuw/gewijzigd, nog niet bevestigd (theoretisch)", "alleen derde partij; niet live getest"
    if h and h.get("availability") not in (None, "beschikbaar", "nog onbekend"):
        return f"niet werkend ({h['availability']})", "bronmonitoring"
    if row.get("state") == "ok":
        n = row.get("items", 0)
        return ("werkend, levert berichten" if n else "werkend, geen berichten in het venster"), "echte run: ok"
    if v == "bewezen":
        return "nieuw/gewijzigd, feed gelezen en geldig (nog geen run)", "feed gelezen op 20-12-2026"
    return "niet werkend (fout of geen feed gevonden)", (row.get("note") or "echte run: fout")[:80]


def build(data_dir, sources=None):
    sources = sources or json.load(open(ROOT / "pipeline/sources.json"))
    st = {r["id"]: r for r in json.load(open(Path(data_dir) / "status.json"))["sources"]}
    hp = Path(data_dir) / "source-health.json"
    hl = json.load(open(hp))["sources"] if hp.exists() else {}
    idx = json.load(open(Path(data_dir) / "index.json"))["articles"]
    cnt = collections.Counter(x["name"] for a in idx for x in a["sources"])
    rows, groups = [], collections.defaultdict(list)
    for s in sources:
        cls, proof = classify(s, st.get(s["id"], {}), hl.get(s["id"]))
        groups[cls].append(s["id"])
        rows.append(f"| {s['name']} | {s['id']} | {s['region']} | {cls} | {proof} | {cnt.get(s['name'], 0)} | {(s.get('validationNote') or st.get(s['id'], {}).get('note') or '')[:140]} |")
    out = [f"# Overzicht van alle {len(sources)} bronnen\n",
           "Gegenereerd door `tests/tools/make_source_doc.py` uit `pipeline/sources.json`, de laatste echte run (`status.json`) en `source-health.json` (indien aanwezig).\n"]
    out += [f"- **{c}**: {len(v)}" for c, v in sorted(groups.items(), key=lambda kv: -len(kv[1]))]
    out += ["", "| Bron | id | Regio | Classificatie | Bewijs | Artikelen | Opmerking |", "|---|---|---|---|---|---|---|"] + rows
    return "\n".join(out) + "\n", groups


if __name__ == "__main__":
    text, groups = build(sys.argv[1])
    Path(sys.argv[2] if len(sys.argv) > 2 else ROOT / "docs/fase2-bronnen.md").write_text(text)
    print({c: len(v) for c, v in groups.items()})
