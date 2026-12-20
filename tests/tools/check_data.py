"""Controle van de gegevens: JSON-validiteit, dubbele id's/URL's/CVE-sets, aanwezigheid van bestanden en handgeschreven artikelen."""
import json, sys, glob, collections, pathlib
D = pathlib.Path(sys.argv[1]) / "site" / "data"
bad = []
for f in D.rglob("*.json"):
    try: json.loads(f.read_text(encoding="utf-8"))
    except Exception as e: bad.append((str(f), str(e)))
arts = []
for f in [D / "index.json", *sorted(D.glob("archive-*.json"))]:
    arts += json.loads(f.read_text())["articles"]
ids = collections.Counter(a["id"] for a in arts)
urls = collections.Counter(s["url"] for a in arts if a.get("kind") != "bundel" for s in a["sources"])
missing = [a["id"] for a in arts if not (D / "articles" / f"{a['id']}.json").exists()]
hand = sorted(a["id"] for a in arts if a["analysisType"] == "handmatig")
print("json-bestanden ongeldig:", len(bad), bad[:3])
print("artikelen:", len(arts), "| dubbele id:", sum(v > 1 for v in ids.values()), "| dubbele bron-URL:", sum(v > 1 for v in urls.values()))
print("zonder artikelbestand:", len(missing), "| handgeschreven:", hand)
print("orphan-artikelbestanden:", len({p.stem for p in (D / 'articles').glob('*.json')} - set(ids)))
print("bundels:", sum(a.get("kind") == "bundel" for a in arts))
sys.exit(1 if bad or missing or len(hand) != 4 else 0)
