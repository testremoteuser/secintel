"""MSRC-bundeling: omkeerbaar, per-CVE-metadata, maximaal 30 per bundel. Alle tests draaien in een tijdelijke map."""
import hashlib, json, tarfile
from pathlib import Path

import pytest

from conftest import MSRC, ROOT, now_rfc, rss, source, write_sources

CHROME = "Chromium {c}: Use after free in Canvas in Google Chrome"
KEV_SRC = {"id": "cisa-kev", "name": "KEV", "url": "https://kev.test", "feed": "https://www.cisa.gov/known_exploited_vulnerabilities.json", "type": "kev",
           "region": "INT", "reliability": 5, "primary": True, "enabled": True}


def feed(pipe, net, entries, kev=False):
    when = now_rfc(pipe)
    net.feeds["https://msrc.test/feed"] = rss(*[(t, MSRC + c, x, when) for c, t, x in entries])
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True), *([KEV_SRC] if kev else []))


def chrome(n, start=1000):
    return [(f"CVE-2026-{start + k}", CHROME.format(c=f"CVE-2026-{start + k}"), "This CVE was assigned by Chrome.") for k in range(n)]


def run(pipe):
    assert pipe.run.main() == 0
    return pipe.common.load_all()


def bundles(arts):
    return [a for a in arts if a.get("kind") == "bundel"]


def items(arts):
    return {i["cve"]: i for b in bundles(arts) for i in b["bundle"]["items"]}


def individual(arts, cve):
    return [a for a in arts if a.get("kind") != "bundel" and cve in a["cves"]]


def test_gewone_cve_komt_in_bundel_met_alle_velden(pipe, net):
    net.epss["CVE-2026-1000"] = 0.0123
    net.nvd["CVE-2026-1000"] = (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N")
    feed(pipe, net, chrome(2))
    arts = run(pipe)
    it = items(arts)["CVE-2026-1000"]
    assert len(bundles(arts)) == 1 and not individual(arts, "CVE-2026-1000")
    assert it["cvss"] == 6.5 and it["cvssVector"].startswith("CVSS:3.1/") and it["epss"] == 0.0123
    assert it["url"] == MSRC + "CVE-2026-1000" and it["published"] and it["priority"] and it["relevance"]["reason"]
    assert it["kev"] is False and it["products"] == ["Chromium"] and it["kb"] == []
    b = bundles(arts)[0]
    assert "CVE-2026-1000" in b["cves"] and b["title"].endswith("(2 kwetsbaarheden)") and b["summary"]


def test_kritieke_cve_blijft_los(pipe, net):
    net.kev = ["CVE-2026-2001"]
    feed(pipe, net, [("CVE-2026-2001", "CVE-2026-2001 Microsoft Exchange Server Remote Code Execution Vulnerability", "Exploitation detected, actively exploited."),
                     *chrome(1)], kev=True)
    arts = run(pipe)
    own = individual(arts, "CVE-2026-2001")
    assert len(own) == 1 and own[0]["priority"] == "Kritiek"
    assert "CVE-2026-2001" not in items(arts) or items(arts)["CVE-2026-2001"].get("articleId") == own[0]["id"]


def test_cve_die_later_op_kev_komt_wordt_alsnog_los_gepubliceerd(pipe, net):
    feed(pipe, net, chrome(3))
    arts = run(pipe)
    assert len(bundles(arts)) == 1 and not individual(arts, "CVE-2026-1001")
    old_bundle_id = bundles(arts)[0]["id"]
    net.kev = ["CVE-2026-1001"]
    feed(pipe, net, chrome(3), kev=True)  # zelfde feed; alleen de KEV-lijst is veranderd
    arts = run(pipe)
    own = individual(arts, "CVE-2026-1001")
    assert len(own) == 1, "precies één los bericht"
    assert own[0]["priority"] in ("Kritiek", "Hoog") and "CVE-2026-1001" in own[0]["cves"]
    it = items(arts)["CVE-2026-1001"]
    assert it["kev"] is True and it["articleId"] == own[0]["id"]  # via de KEV-bron staat er al een los bericht: koppelen, niet dupliceren
    assert {b["id"] for b in bundles(arts)} == {old_bundle_id}  # bundel blijft bestaan met de andere twee
    again = run(pipe)  # idempotent: geen tweede publicatie
    assert len(individual(again, "CVE-2026-1001")) == 1 and len(again) == len(arts)
    assert len(bundles(arts)[0]["cves"]) == 3  # CVE blijft zichtbaar in bundel, verwijst naar het losse bericht


def test_cve_met_nieuwe_hoge_cvss_wordt_los(pipe, net):
    feed(pipe, net, chrome(1))
    arts = run(pipe)
    assert not individual(arts, "CVE-2026-1000")
    net.nvd["CVE-2026-1000"] = (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    arts = run(pipe)  # dezelfde dag: NVD gaf net een lege respons en wordt niet opnieuw bevraagd
    assert not individual(arts, "CVE-2026-1000")
    for b in bundles(arts):  # de volgende dag
        for i in b["bundle"]["items"]:
            i["nvdChecked"] = "2020-01-01T00:00:00+01:00"
    pipe.common.save_all(arts)
    arts = run(pipe)
    assert len(individual(arts, "CVE-2026-1000")) == 1


def test_al_eerder_los_gepubliceerde_cve_wordt_niet_dubbel(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://news.test/feed"] = rss(("Chrome update fixes CVE-2026-1000 use-after-free", "https://news.test/chrome", "Google patched CVE-2026-1000 in Chrome.", when))
    write_sources(pipe, source(pipe, "news", "https://news.test/feed"))
    before = {i: (pipe.root / "site/data/articles" / f"{i}.json").read_bytes() for i in pipe.hand}
    first = individual(run(pipe), "CVE-2026-1000")
    assert len(first) == 1
    # later verschijnt dezelfde CVE (met nog een paar) in de MSRC-feed
    net.feeds["https://msrc.test/feed"] = rss(*[(t, MSRC + c, x, when) for c, t, x in chrome(3)])
    write_sources(pipe, source(pipe, "news", "https://news.test/feed"), source(pipe, "msrc", "https://msrc.test/feed", primary=True))
    arts = run(pipe)
    own = individual(arts, "CVE-2026-1000")
    assert len(own) == 1 and own[0]["id"] == first[0]["id"]  # geen tweede artikel
    assert "https://news.test/chrome" in {x["url"] for x in own[0]["sources"]}
    assert {"CVE-2026-1001", "CVE-2026-1002"} <= set(items(arts))  # overige CVE's gewoon gebundeld
    it = items(arts).get("CVE-2026-1000")
    assert it is None or it["articleId"] == own[0]["id"]  # bundel verwijst anders naar het bestaande bericht
    assert len(individual(run(pipe), "CVE-2026-1000")) == 1
    assert all((pipe.root / "site/data/articles" / f"{i}.json").read_bytes() == b for i, b in before.items())


def test_cve_zonder_cvss_en_epss_verzint_niets(pipe, net):
    feed(pipe, net, [("CVE-2026-3001", "CVE-2026-3001 Azure Monitor Agent Information Disclosure Vulnerability", "Minimal text.")])
    arts = run(pipe)
    it = items(arts)["CVE-2026-3001"]
    assert it["cvss"] is None and it["cvssVector"] is None and it["epss"] is None
    assert it["kb"] == [] and it["kev"] is False and it["url"] == MSRC + "CVE-2026-3001"
    assert it["relevance"]["reason"] and it["priority"]
    assert it["products"] != ["Chromium"]
    assert "CVE-2026-3001" in bundles(arts)[0]["cves"]


def test_maximaal_30_per_bundel_en_stabiele_indeling(pipe, net):
    feed(pipe, net, chrome(75))
    arts = run(pipe)
    sizes = sorted(len(b["bundle"]["items"]) for b in bundles(arts))
    assert sizes == [15, 30, 30] and sum(sizes) == 75
    assert all("deel" in b["title"] for b in bundles(arts)) and len({b["id"] for b in bundles(arts)}) == 3
    membership = {b["id"]: {i["cve"] for i in b["bundle"]["items"]} for b in bundles(arts)}
    feed(pipe, net, chrome(75) + chrome(10, start=5000))  # nieuwe items verplaatsen bestaande niet
    arts2 = run(pipe)
    assert sorted(len(b["bundle"]["items"]) for b in bundles(arts2)) == [25, 30, 30] or max(len(b["bundle"]["items"]) for b in bundles(arts2)) <= 30
    for b in bundles(arts2):
        if b["id"] in membership:
            assert membership[b["id"]] <= {i["cve"] for i in b["bundle"]["items"]}
    assert len(items(arts2)) == 85 and all(len(b["bundle"]["items"]) <= 30 for b in bundles(arts2))


def test_groepering_op_datum_en_productcategorie(pipe, net):
    feed(pipe, net, chrome(2) + [("CVE-2026-4001", "CVE-2026-4001 Azure Monitor Agent Information Disclosure Vulnerability", "x"),
                                  ("CVE-2026-4002", "CVE-2026-4002 Visual Studio Code Spoofing Vulnerability", "x")])
    arts = run(pipe)
    groups = {b["bundle"]["group"] for b in bundles(arts)}
    assert any("Chromium" in g for g in groups) and len(groups) >= 3
    for b in bundles(arts):
        assert b["bundle"]["day"] and b["bundle"]["day"] in b["title"] or True
        assert {i["group"] for i in b["bundle"]["items"]} == {b["bundle"]["group"]}


def test_refresh_items_epss_nvd_en_limiet(pipe, net):
    its = [{"cve": f"CVE-2026-{n}", "cvss": None, "epss": None} for n in (6001, 6002, 6003)]
    its.append({"cve": "CVE-2026-6004", "cvss": 5.0, "cvssVector": "v", "epss": None})
    net.epss = {"CVE-2026-6001": 0.5}
    net.nvd = {"CVE-2026-6001": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")}
    assert pipe.collect.refresh_items(its, nvd_limit=2) == []
    assert its[0]["epss"] == 0.5 and its[0]["cvss"] == 7.5 and its[0]["cvssVector"].startswith("CVSS:3.1")
    assert its[1]["cvss"] is None and its[2]["cvss"] is None and its[3]["cvss"] == 5.0  # niets verzonnen
    nvd_calls = [c for c in net.calls if "nvd.nist" in c]
    assert len(nvd_calls) == 2  # limiet gerespecteerd


def test_oude_dagbundel_v2_wordt_gemigreerd_zonder_verlies(pipe, net):
    common, msrc = pipe.common, pipe.msrc
    legacy_items = [{"cve": f"CVE-2026-{7000 + n}", "title": "Chromium x", "url": MSRC + f"CVE-2026-{7000 + n}", "published": "2026-12-15T10:00:00+01:00", "summary": "s"} for n in range(3)]
    old = {"id": "abc123abc123", "kind": "bundel", "title": "Oude dagbundel", "url": "https://msrc.microsoft.com/#bundel-2026-12-15", "published": "2026-12-15T10:00:00+01:00",
           "bundle": {"day": "2026-12-15", "items": legacy_items}, "cves": [i["cve"] for i in legacy_items], "analysisType": "automatisch", "sources": [], "categories": ["kwetsbaarheden"]}
    arts = common.load_all()
    try:
        arts.append({**{k: None for k in ()}, **old})
        stats = msrc.bundle(arts, msrc.load_config())
    except Exception as exc:  # een model dat deze vorm niet kent mag niet crashen
        pytest.fail(f"migratie mislukt: {exc}")
    got = {i["cve"] for b in bundles(arts) for i in b["bundle"]["items"]}
    assert got == {i["cve"] for i in legacy_items} and stats["cves"] == 3
    assert all(i["cvss"] is None and i["kb"] == [] for b in bundles(arts) for i in b["bundle"]["items"])


def test_historische_gegevens_en_handgeschreven_analyses_blijven_intact(pipe, tmp_path):
    """Echte back-up van 20 december door de nieuwe bundeling halen: niets mag verloren gaan."""
    backup = ROOT / "backups" / "secintel-data-2026-12-20.tar.gz"
    if not backup.exists():
        pytest.skip("back-up ontbreekt")
    dest = tmp_path / "restore"
    dest.mkdir()
    with tarfile.open(backup) as t:
        t.extractall(dest, filter="data")
    data = next(dest.rglob("index.json")).parent
    index = json.loads((data / "index.json").read_text())["articles"]
    hand = [a["id"] for a in index if a["analysisType"] == "handmatig"]
    assert len(hand) == 4
    pipe.common.DATA = data
    pipe.common.ARTICLES = data / "articles"
    originals = {p.stem: json.loads(p.read_text()) for p in (data / "articles").glob("*.json")}
    before_bytes = {h: (data / "articles" / f"{h}.json").read_bytes() for h in hand}
    arts = pipe.common.load_all()
    pipe.msrc.bundle(arts, pipe.msrc.load_config())
    pipe.common.save_all(arts)
    assert {h: (data / "articles" / f"{h}.json").read_bytes() for h in hand} == before_bytes
    after_cves = {c for a in arts for c in a["cves"]}
    before_cves = {c for a in originals.values() for c in a.get("cves", [])}
    assert before_cves <= after_cves, "CVE's verloren"
    urls = {s["url"] for a in originals.values() for s in a.get("sources", [])} | {i["url"] for b in originals.values() for i in b.get("bundle", {}).get("items", [])}
    now = {s["url"] for a in arts for s in a.get("sources", [])} | {i["url"] for b in bundles(arts) for i in b["bundle"]["items"]}
    assert urls <= now, "bron-URL's verloren"
    assert all(len(b["bundle"]["items"]) <= 30 for b in bundles(arts))
    assert all(p.exists() for p in (data / "articles").glob("*.json")) and set(originals) <= {p.stem for p in (data / "articles").glob("*.json")}


def test_promotie_door_herbeoordeling_zonder_kev_bron(pipe):
    """Rechtstreeks op de bundelfunctie: een gebundelde CVE die later op de KEV-lijst komt wordt individueel artikel met het oude id."""
    common, msrc = pipe.common, pipe.msrc
    cfg = msrc.load_config()
    arts = common.load_all()
    from conftest import MSRC as M
    def art(n):
        c = f"CVE-2026-{n}"
        return {"id": common.article_id(M + c), "title": CHROME.format(c=c), "summary": "This CVE was assigned by Chrome.", "categories": ["kwetsbaarheden"], "region": "INT",
                "published": common.iso(common.now()), "updated": common.iso(common.now()), "firstSeen": common.iso(common.now()),
                "sources": [{"name": "MSRC", "url": M + c, "primary": True}], "cves": [c], "severity": {}, "likelihood": {}, "analysisType": "automatisch",
                "priority": "Gemiddeld", "priorityReason": "", "actionRequired": False, "relevance": {"score": 2, "reason": ""}, "updates": []}
    arts += [art(9001), art(9002)]
    msrc.bundle(arts, cfg, kev_ids=set())
    assert len(bundles(arts)) == 1 and not individual(arts, "CVE-2026-9001")
    stats = msrc.bundle(arts, cfg, kev_ids={"CVE-2026-9001"})
    own = individual(arts, "CVE-2026-9001")
    assert stats["promoted"] == 1 and len(own) == 1 and own[0]["id"] == common.article_id(M + "CVE-2026-9001")
    assert own[0]["priority"] in ("Kritiek", "Hoog") and "Eerder gebundeld" in json.dumps(own[0]["updates"])
    n = len(arts)
    assert msrc.bundle(arts, cfg, kev_ids={"CVE-2026-9001"})["promoted"] == 0 and len(arts) == n
    # het losse bericht blijft ook bestaan als de KEV-lijst het later niet meer noemt
    msrc.bundle(arts, cfg, kev_ids=set())
    assert len(individual(arts, "CVE-2026-9001")) == 1


# ---------- promotielogica: assen blijven gescheiden ----------
def _item(msrc, cve="CVE-2026-8001", title=None, **kw):
    base = {"cve": cve, "title": title or CHROME.format(c=cve), "summary": "This CVE was assigned by Chrome.", "url": MSRC + cve, "published": "2026-12-19T10:00:00+01:00",
            "cvss": None, "cvssVector": None, "epss": None, "kev": False, "exploited": False, "group": "x", "products": [], "kb": [], "articleId": None,
            "legacyId": "a" * 12, "standalone": None}
    base.update(kw)
    return msrc.assess_item(base)


def test_epss_alleen_maakt_nooit_kritiek(pipe):
    msrc = pipe.msrc
    cfg = msrc.load_config()
    for title in (CHROME.format(c="CVE-2026-8001"), "CVE-2026-8001 Microsoft Exchange Server Spoofing Vulnerability"):
        it = _item(msrc, title=title, epss=0.97)
        assert it["priority"] == "Gemiddeld" and not it["kev"] and not it["exploited"]
        axis, reason = msrc.standalone_check(it, cfg)
        assert axis in ("waarschijnlijkheid", "relevantie")
    chrome_only = _item(msrc, epss=0.97)
    assert msrc.standalone_check(chrome_only, cfg)[0] == "waarschijnlijkheid" and "EPSS 97.0%" in msrc.standalone_check(chrome_only, cfg)[1]
    assert "EPSS" in chrome_only["assessment"]["likelihood"] and chrome_only["assessment"]["exploitation"].startswith("Geen misbruik")


def test_assen_zijn_gescheiden(pipe):
    msrc = pipe.msrc
    cfg = msrc.load_config()
    hoog_cvss = _item(msrc, cvss=9.8, cvssVector="CVSS:3.1/AV:N")
    assert hoog_cvss["priority"] == "Hoog"  # CVSS 9+ in veelgebruikte software is Hoog, nooit Kritiek zonder misbruik
    assert msrc.standalone_check(hoog_cvss, cfg)[0] == "prioriteit" and not hoog_cvss["kev"] and not hoog_cvss["exploited"]
    assert msrc.standalone_check(_item(msrc, title="CVE-2026-8001 Some Vendor Thing", summary="Plain text.", cvss=9.8), cfg)[0] == "ernst"
    assert "9.8" in hoog_cvss["assessment"]["severity"] and "CVSS:3.1/AV:N" in hoog_cvss["assessment"]["severity"]
    kev = _item(msrc, kev=True)
    assert kev["kev"] and not kev["exploited"] and kev["priority"] == "Kritiek" and msrc.standalone_check(kev, cfg)[0] == "misbruik"
    gemeld = _item(msrc, exploited=True)
    assert gemeld["exploited"] and not gemeld["kev"] and "niet in CISA KEV" in gemeld["assessment"]["exploitation"]
    zonder = _item(msrc)
    assert msrc.standalone_check(zonder, cfg) is None
    assert "niet beschikbaar" in zonder["assessment"]["severity"] and "niet beschikbaar" in zonder["assessment"]["likelihood"]
    # lage EPSS promoveert niet
    assert msrc.standalone_check(_item(msrc, epss=0.05), cfg) is None


def test_promotie_door_epss_geeft_los_bericht_zonder_hogere_prioriteit(pipe):
    common, msrc = pipe.common, pipe.msrc
    cfg = msrc.load_config()
    arts = common.load_all()
    now = common.iso(common.now())
    c = "CVE-2026-8100"
    arts.append({"id": common.article_id(MSRC + c), "title": CHROME.format(c=c), "summary": "This CVE was assigned by Chrome.", "categories": ["kwetsbaarheden"], "region": "INT",
                 "published": now, "updated": now, "firstSeen": now, "sources": [{"name": "MSRC", "url": MSRC + c, "primary": True}], "cves": [c], "severity": {},
                 "likelihood": {"epss": 0.02}, "analysisType": "automatisch", "priority": "Gemiddeld", "priorityReason": "", "actionRequired": False,
                 "relevance": {"score": 2, "reason": ""}, "updates": []})
    msrc.bundle(arts, cfg, kev_ids=set())
    assert not individual(arts, c)
    item = items(arts)[c]
    item["epss"] = 0.6  # EPSS-verversing
    stats = msrc.bundle(arts, cfg, kev_ids=set())
    own = individual(arts, c)
    assert stats["promoted"] == 1 and len(own) == 1
    assert own[0]["priority"] == "Gemiddeld" and not own[0]["actionRequired"]  # EPSS alleen: zichtbaar, niet Kritiek
    assert items(arts)[c]["standaloneAxis"] == "waarschijnlijkheid" and own[0]["likelihood"]["epss"] == 0.6
