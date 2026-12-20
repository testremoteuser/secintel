"""Volledige pipeline-run (run.main) op een geïsoleerde kopie van de actuele dataset, met nagebootst internet.
Gebruik: fullrun.py <repo-met-actuele-data> <werkmap> [<vorige-uitkomst-dir voor vergelijking>]
Drie runs: 1 = eerste run, 2 = herhaling (moet stabiel zijn), 3 = KEV-melding + nieuwe MSRC-items + EPSS-stijging."""
import hashlib, json, shutil, sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
live, work = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
if work.exists():
    shutil.rmtree(work)
shutil.copytree(live / "site", work / "site")
for f in (ROOT / "site").iterdir():  # nieuwe website-bestanden (geen data) over de actuele site heen
    if f.is_file():
        shutil.copy(f, work / "site" / f.name)
shutil.copytree(ROOT / "pipeline", work / "pipeline", ignore=shutil.ignore_patterns("__pycache__"))
sys.path.insert(0, str(work / "pipeline"))
import common, collect, run  # noqa: E402
from conftest import Net, rss  # noqa: E402
assert str(common.DATA).startswith(str(work))
collect.time_sleep = None
import time; time.sleep = lambda s: None

P = "https://msrc.microsoft.com/update-guide/vulnerability/"
orig = json.load(open(live / "site/data/index.json"))["articles"]
msrc_orig = []
for a in orig:
    if len(a["sources"]) == 1 and a["sources"][0]["url"].startswith(P):
        msrc_orig.append(json.load(open(live / "site/data/articles" / f"{a['id']}.json")))
net = Net()
collect.get = net
collect.allowed = lambda url: True
collect.page_text = lambda url, limit=12000: ""
when = "Sat, 19 Dec 2026 12:00:00 +0000"


def feed(extra=()):
    entries = [(a["title"], a["sources"][0]["url"], a["summary"], when) for a in msrc_orig] + list(extra)
    net.feeds["https://msrc.test/feed"] = rss(*entries)


def write_sources():
    src = [{"id": "msrc", "name": "MSRC", "url": "https://msrc.test", "feed": "https://msrc.test/feed", "type": "rss", "region": "INT", "reliability": 5, "primary": True, "enabled": True},
           {"id": "cisa-kev", "name": "KEV", "url": "https://kev.test", "feed": "https://www.cisa.gov/known_exploited_vulnerabilities.json", "type": "kev", "region": "INT",
            "reliability": 5, "primary": True, "enabled": True}]
    (work / "pipeline/sources.json").write_text(json.dumps(src))


def digest():
    out = {}
    for p in sorted((work / "site/data").rglob("*")):
        if p.is_file() and p.name != "status.json":
            out[str(p.relative_to(work / "site/data"))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def state():
    arts = common.load_all()
    bs = [a for a in arts if a.get("kind") == "bundel"]
    return arts, {b["id"]: sorted(i["cve"] for i in b["bundle"]["items"]) for b in bs}


write_sources()
cves = sorted(c for a in msrc_orig for c in a["cves"])
net.epss = {c: 0.01 for c in cves[:200]}
net.nvd = {cves[0]: (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")}
feed()
R = {}
assert run.main() == 0
arts1, memb1 = state(); d1 = digest(); shutil.copytree(work / "site/data", work / "snap1")
R["run1"] = {"artikelen": len(arts1), "bundels": len(memb1), "max_per_bundel": max(map(len, memb1.values())), "cves_in_items": sum(map(len, memb1.values()))}
assert run.main() == 0
arts2, memb2 = state(); d2 = digest(); shutil.copytree(work / "site/data", work / "snap2")
R["run2_stabiel"] = {"zelfde_bundels_en_leden": memb1 == memb2, "bestanden_gelijk": d1 == d2, "verschillen": [k for k in set(d1) | set(d2) if d1.get(k) != d2.get(k)][:5]}
# run 3: KEV + hoge EPSS + nieuwe MSRC-items
b_cve = next(c for c in cves[1:] if any(c in m for m in memb2.values()))
epss_cve = next(c for c in cves[1:] if c != b_cve and any(c in m for m in memb2.values()))
new = [(f"Chromium CVE-2026-9{n}: Use after free in Canvas in Google Chrome", f"{P}CVE-2026-9{n}", "This CVE was assigned by Chrome.", when) for n in range(100, 105)]
feed(new)
net.kev = [b_cve]
net.epss[epss_cve] = 0.8
assert run.main() == 0
arts3, memb3 = state()
per = {}
for a in arts3:
    if a.get("kind") != "bundel" and len(a["cves"]) <= 3:  # overzichtsartikelen met veel CVE's tellen niet mee
        for c in a["cves"]:
            per.setdefault(c, []).append(a["id"])
R["run3"] = {"artikelen": len(arts3), "bundels": len(memb3), "max_per_bundel": max(map(len, memb3.values())),
             "kev_cve_los": per.get(b_cve), "epss_cve_los": per.get(epss_cve), "epss_cve_prioriteit": next((a["priority"] for a in arts3 if a["id"] in per.get(epss_cve, [])), None),
             "nieuwe_cves_gebundeld": sum(any(f"CVE-2026-9{n}" in m for m in memb3.values()) for n in range(100, 105)),
             "cve_met_meer_dan_een_los_artikel": {c: v for c, v in per.items() if len(v) > 1}}
bundled_before = {c for m in memb2.values() for c in m}
bundled_after = {c for m in memb3.values() for c in m}
R["run3"]["bundelleden_verloren"] = sorted(bundled_before - bundled_after)
R["run3"]["bestaande_bundels_verplaatst"] = sum(1 for k, v in memb2.items() if k in memb3 and not set(v) <= set(memb3[k]))
# integriteit t.o.v. de actuele dataset
orig_all = [json.load(open(live / "site/data/articles" / f"{a['id']}.json")) for a in orig]
have_cves = {c for a in arts3 for c in a["cves"]}
urls_now = {s["url"] for a in arts3 for s in a.get("sources", [])} | {i["url"] for a in arts3 if a.get("kind") == "bundel" for i in a["bundle"]["items"]}
R["integriteit"] = {"cves_verloren": sorted({c for a in orig_all for c in a["cves"]} - have_cves)[:5],
                    "bron_urls_verloren": sorted({s["url"] for a in orig_all for s in a["sources"]} - urls_now)[:5],
                    "dubbele_id": len(arts3) - len({a["id"] for a in arts3}),
                    "handgeschreven_gelijk": all((work / "site/data/articles" / f"{a['id']}.json").read_bytes() == (live / "site/data/articles" / f"{a['id']}.json").read_bytes() for a in orig if a["analysisType"] == "handmatig"),
                    "artikelbestanden_verdwenen": sorted(p.name for p in (live / "site/data/articles").glob("*.json") if not (work / "site/data/articles" / p.name).exists())[:5]}
R["status_errors"] = json.load(open(work / "site/data/status.json")).get("errors")
R["msrc"] = json.load(open(work / "site/data/status.json")).get("msrc")
json.dump({"leden": memb3}, open(work / "leden.json", "w"))
print(json.dumps(R, indent=1, ensure_ascii=False))
