"""Fase 2: volledige run met de ECHTE bronnenlijst (68 bronnen) op een kopie van de actuele dataset; internet nagebootst.
Bronnen die in de live-run 'ok' waren leveren hun bestaande berichten opnieuw (bekend) plus één nieuw bericht; mislukte bronnen
geven dezelfde fout als live; EDPB, DTC, AP en Europol leveren bericht-vormen zoals hun echte feeds.
Gebruik: fullrun2.py <repo-met-actuele-data> <werkmap>"""
import json, shutil, sys, time
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
live, work = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
if work.exists():
    shutil.rmtree(work)
shutil.copytree(live / "site", work / "site")
for f in (ROOT / "site").iterdir():
    if f.is_file():
        shutil.copy(f, work / "site" / f.name)
shutil.copytree(ROOT / "pipeline", work / "pipeline", ignore=shutil.ignore_patterns("__pycache__"))
sys.path.insert(0, str(work / "pipeline"))
import requests  # noqa: E402
import common, collect, run  # noqa: E402
from email.utils import format_datetime  # noqa: E402
assert str(common.DATA).startswith(str(work))
time.sleep = lambda s: None

st = {s["id"]: s for s in json.load(open(live / "site/data/status.json"))["sources"]}
orig = json.load(open(live / "site/data/index.json"))["articles"]
srcs = json.load(open(work / "pipeline/sources.json"))
when = format_datetime(common.now())
feeds = {}
by_source = {}
for a in orig:
    for s in a["sources"]:
        by_source.setdefault(s["name"], []).append(s)


def item(t, u, d, x="", when=when):
    return f"<item><title>{t}</title><link>{u}</link><pubDate>{when}</pubDate><description>{x}</description></item>"


odd = common.now().astimezone().strftime("%Y-%m-%dCET%H:%M:%S +0100")
special = {
    "dtc": ("https://www.digitaltrustcenter.nl/rss.xml", f"<item><title>Actief misbruik kwetsbaarheden Fortinet producten</title><link>https://www.digitaltrustcenter.nl/nieuws/fortinet-test</link><pubDate>{odd}</pubDate><description>Fortinet kwetsbaarheid wordt actief misbruikt.</description></item>"),
    "edpb": ("https://www.edpb.europa.eu/feed/news_en", item("Hellenic DPA fines Teleperformance Greece EUR 100 000 for GDPR breaches", "https://www.edpb.europa.eu/news/hellenic-dpa-test_en", "", "Fine for personal data processing.")),
    "ap": ("https://autoriteitpersoonsgegevens.nl/nl/rss", item("AP: veel meer datalekken door cyberaanvallen", "https://www.autoriteitpersoonsgegevens.nl/actueel/ap-datalekken-test", "", "Meer datalekken.")),
    "europol": ("https://www.europol.europa.eu/cms/api/rss/news", item("Europol takes down ransomware infrastructure", "https://www.europol.europa.eu/media-press/newsroom/news/ransomware-test", "", "Ransomware operation.")),
}
for s in srcs:
    if s["id"] in special:
        s["feed"] = special[s["id"]][0]
        feeds[s["feed"]] = f"<?xml version='1.0'?><rss version='2.0'><channel><title>t</title>{special[s['id']][1]}</channel></rss>".encode()
        continue
    if s.get("type") in ("manual", "search") or st.get(s["id"], {}).get("state") != "ok" or s["type"] == "kev":
        continue
    if not s.get("feed"):  # feed werd live automatisch ontdekt: serveer de homepage met <link rel=alternate> en de ontdekte feed
        found = st[s["id"]]["feed"]
        feeds[s["url"]] = f'<html><head><link rel="alternate" type="application/rss+xml" href="{found}"></head></html>'.encode()
        s = {**s, "feed": found}
    known = by_source.get(s["name"], [])[:5]
    body = "".join(item(k["title"], k["url"], "", "bekend bericht", when) for k in known)
    body += item(f"Nieuw bericht van {s['name']} over een kwetsbaarheid in beveiliging", f"https://example.invalid/{s['id']}/nieuw", "", "Security vulnerability.")
    feeds[s["feed"]] = f"<?xml version='1.0'?><rss version='2.0'><channel><title>t</title>{body}</channel></rss>".encode()
json.dump(srcs, open(work / "pipeline/sources.json", "w"), indent=1)


class R:
    def __init__(self, c=b"", js=None):
        self.content, self._js, self.text, self.status_code, self.headers = c, js, c.decode(errors="ignore"), 200, {}

    def json(self):
        return self._js


calls = []


def fake_get(url, timeout=25):
    calls.append(url)
    if url in feeds:
        return R(feeds[url])
    if "known_exploited" in url:
        return R(js={"vulnerabilities": []})
    if "first.org" in url:
        return R(js={"data": []})
    if "nvd.nist" in url:
        return R(js={"vulnerabilities": []})
    resp = requests.Response()
    resp.status_code = 403 if any(h in url for h in ("informatiebeveiligingsdienst", "belgium.be", "bio-overheid", "cyber.gov.au", "nsa.gov", "cybernews")) else 404
    raise requests.HTTPError(f"{resp.status_code} Client Error for url: {url}", response=resp)


collect.get = fake_get
collect.allowed = lambda url: True
collect.page_text = lambda url, limit=12000: ""
t0 = time.monotonic()
assert run.main() == 0
first = json.load(open(work / "site/data/status.json"))  # status van de eerste run
assert run.main() == 0  # tweede run: geblokkeerde bronnen worden overgeslagen
dur = time.monotonic() - t0
arts = common.load_all()
s2 = first
h = json.load(open(work / "site/data/source-health.json"))["sources"]
orig_all = [json.load(open(live / "site/data/articles" / f"{a['id']}.json")) for a in orig]
R_ = {
    "live_status_ok_fout": [sum(v["state"] == "ok" for v in st.values()), sum(v["state"] == "fout" for v in st.values())], "bronnen": {"ok": s2["ok"], "fout": s2["failed"], "nieuw": s2["new"], "dubbel_samengevoegd": s2["duplicatesMerged"], "al_bekend": s2["alreadyKnown"], "reeds_gebundeld": s2["alreadyBundled"]},
    "nieuw_per_bron": {r["id"]: r["new"] for r in s2["sources"] if r.get("new")},
    "gezondheid": {k: v["health"] for k, v in h.items() if v["health"] != "werkend"},
    "artikelen": {"voor": len(orig), "na": len(arts)},
    "integriteit": {"cves_verloren": sorted({c for a in orig_all for c in a["cves"]} - {c for a in arts for c in a["cves"]})[:5],
                    "bron_urls_verloren": sorted({s["url"] for a in orig_all for s in a["sources"]} - {s["url"] for a in arts for s in a["sources"]} - {i["url"] for a in arts if a.get("kind") == "bundel" for i in a["bundle"]["items"]})[:5],
                    "dubbele_id": len(arts) - len({a["id"] for a in arts}),
                    "handgeschreven_gelijk": all((work / "site/data/articles" / f"{a['id']}.json").read_bytes() == (live / "site/data/articles" / f"{a['id']}.json").read_bytes() for a in orig if a["analysisType"] == "handmatig"),
                    "artikelbestanden_verdwenen": sorted(p.name for p in (live / "site/data/articles").glob("*.json") if not (work / "site/data/articles" / p.name).exists())[:5]},
    "bundels": {"aantal": sum(a.get("kind") == "bundel" for a in arts), "max": max(len(a["bundle"]["items"]) for a in arts if a.get("kind") == "bundel")},
    "nieuwe_nl_eu_artikelen": [(a["region"], a["title"][:70], a["sources"][0]["name"]) for a in arts if a["firstSeen"] >= s2["lastRun"][:10] and a["region"] in ("NL", "EU")][:12],
    "tweede_run_overgeslagen": sorted(r["id"] for r in json.load(open(work / "site/data/status.json"))["sources"] if r["state"] == "overgeslagen"),
    "beschikbaarheid": dict(__import__("collections").Counter(v["availability"] for v in h.values())), "activiteit": dict(__import__("collections").Counter(v["activity"] for v in h.values())),
    "review_wachtrij": len(json.load(open(work / "site/data/review-queue.json"))["items"]),
    "http_aanvragen": len(calls), "looptijd_seconden_gesimuleerd": round(dur, 1), "status_duur": s2["durationSeconds"], "run2_nieuw": json.load(open(work / "site/data/status.json"))["new"], "errors": s2["errors"],
}
print(json.dumps(R_, indent=1, ensure_ascii=False))
