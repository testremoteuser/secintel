"""Fase 2: brondekking, tolerante datums, bronmonitoring en ontdubbeling. Alle tests draaien in een tijdelijke map."""
import json
from datetime import timedelta

import pytest

from conftest import ROOT, now_rfc, rss, source, write_sources

VALID = {"bewezen", "bewezen-door-run", "indirect", "geen-feed", "niet-werkend", "geblokkeerd"}


def test_bronnenlijst_is_consistent():
    src = json.loads((ROOT / "pipeline" / "sources.json").read_text())
    ids = [s["id"] for s in src]
    assert len(ids) == len(set(ids)) == 69
    for s in src:
        assert {"id", "name", "url", "type", "region", "reliability", "primary", "enabled"} <= set(s)
        assert s["region"] in ("NL", "EU", "INT") and 1 <= s["reliability"] <= 5
        assert s.get("validation", "bewezen") in VALID
        if s.get("feed"):
            assert s["feed"].startswith("https://"), s["id"]
    by = {s["id"]: s for s in src}
    for ident in ("dtc", "edpb", "ap", "europol"):  # nieuw ingevulde feeds hebben altijd een onderbouwing
        assert by[ident]["feed"] and by[ident]["validation"] and by[ident]["validationNote"]
    assert by["dtc"]["feed"] == "https://www.digitaltrustcenter.nl/rss.xml" and by["edpb"]["feed"] == "https://www.edpb.europa.eu/feed/news_en"
    assert all(by[i]["validation"] == "geblokkeerd" for i in ("ibd", "cert-be", "bio", "acsc", "nsa", "cybernews"))  # 403 wordt niet omzeild


def test_datum_met_tijdzonenaam_zoals_digital_trust_center(pipe):
    odd = pipe.collect.odd_date
    assert odd("2025-12-16CET13:29:41 +0100") == "2025-12-16T12:29:41Z"
    assert odd("2025-11-10CET15:48:08 +0100") == "2025-11-10T14:48:08Z"
    assert odd("2025-12-16 13:29 -0500") == "2025-12-16T18:29:00Z"
    assert odd("gisteren") is None and odd("") is None and odd(None) is None and odd("2025-13-45CET99:00:00 +0100") is None


def feed_dtc(pipe, when):
    stamp = (pipe.common.now()).astimezone().strftime("%Y-%m-%dCET%H:%M:%S +0100")
    body = f"""<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>DTC</title>
    <item><title>Actief misbruik kwetsbaarheden Fortinet producten</title><link>https://www.digitaltrustcenter.nl/nieuws/fortinet</link><pubDate>{stamp}</pubDate><description>Kwetsbaarheid CVE-2026-99001 wordt actief misbruikt.</description></item>
    <item><title>Item zonder datum</title><link>https://www.digitaltrustcenter.nl/nieuws/zonder</link><description>x</description></item>
    <item><title>Oud bericht</title><link>https://www.digitaltrustcenter.nl/nieuws/oud</link><pubDate>2025-01-02CET10:00:00 +0100</pubDate><description>x</description></item></channel></rss>"""
    return body.encode()


def test_dtc_feed_met_afwijkende_datum_levert_bericht(pipe, net):
    net.feeds["https://dtc.test/rss.xml"] = feed_dtc(pipe, None)
    write_sources(pipe, source(pipe, "dtc", "https://dtc.test/rss.xml", region="NL", primary=True, maxAgeDays=14))
    assert pipe.run.main() == 0
    st = json.loads((pipe.root / "site/data/status.json").read_text())
    row = st["sources"][0]
    assert row["counts"] == {"found": 3, "noDate": 1, "tooOld": 1, "badItem": 0, "filtered": 0, "review": 0, "kept": 1}
    assert row["new"] == 1 and row["merged"] == 0 and row["newestItem"] and row["seconds"] >= 0
    arts = [a for a in pipe.common.load_all() if a["analysisType"] == "automatisch"]
    assert len(arts) == 1 and arts[0]["sources"][0]["url"].endswith("/fortinet") and arts[0]["cves"] == ["CVE-2026-99001"]
    assert arts[0]["published"] != arts[0]["firstSeen"]  # publicatiedatum en verzameldatum afzonderlijk


def test_filter_laat_privacy_en_nis2_door_maar_niet_irrelevant(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://edpb.test/feed"] = rss(
        ("Hellenic DPA fines Teleperformance Greece EUR 100 000 for GDPR breaches", "https://edpb.test/1", "Fine for processing of personal data.", when),
        ("Norwegian DPA fines company for publishing personal data without a lawful basis", "https://edpb.test/2", "Data protection authority decision.", when),
        ("Wijziging openingstijden loket", "https://edpb.test/3", "Het loket is dinsdag dicht.", when),
        ("Europese lidstaten bespreken NIS2-implementatie", "https://edpb.test/4", "Toezicht op NIS2.", when))
    write_sources(pipe, source(pipe, "edpb", "https://edpb.test/feed", region="EU", primary=True, filter=True))
    assert pipe.run.main() == 0
    titles = {a["title"] for a in pipe.common.load_all() if a["analysisType"] == "automatisch"}
    assert len(titles) == 3 and not any("openingstijden" in t for t in titles)
    row = json.loads((pipe.root / "site/data/status.json").read_text())["sources"][0]
    assert row["counts"]["filtered"] == 1


def test_dubbele_berichtgeving_nl_en_eu_wordt_samengevoegd_met_tellers(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://nl.test/feed"] = rss(("Fortinet-lek CVE-2026-99002 wordt actief misbruikt", "https://nl.test/1", "Fortinet kwetsbaarheid CVE-2026-99002 wordt misbruikt.", when))
    net.feeds["https://eu.test/feed"] = rss(("Actively exploited Fortinet vulnerability CVE-2026-99002", "https://eu.test/1", "Fortinet CVE-2026-99002 is exploited.", when),
                                           ("Actively exploited Fortinet vulnerability CVE-2026-99002", "https://eu.test/1?utm_source=x", "again", when))
    write_sources(pipe, source(pipe, "nl", "https://nl.test/feed", region="NL", primary=True), source(pipe, "eu", "https://eu.test/feed", region="EU"))
    assert pipe.run.main() == 0
    st = json.loads((pipe.root / "site/data/status.json").read_text())
    auto = [a for a in pipe.common.load_all() if a["analysisType"] == "automatisch"]
    assert len(auto) == 1 and len(auto[0]["sources"]) == 2  # twee invalshoeken/bronnen, één artikel; eigen bron-URL's bewaard
    assert st["duplicatesMerged"] >= 1 and st["new"] == 1
    new = {r["id"]: r["new"] for r in st["sources"]}
    assert new == {"nl": 1, "eu": 0}
    assert {s["url"] for s in auto[0]["sources"]} >= {"https://nl.test/1"}


def test_dezelfde_run_twee_keer_geeft_geen_dubbele_artikelen_en_telt_bekende_urls(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://a.test/feed"] = rss(("Ransomware treft gemeente", "https://a.test/1", "Ransomware aanval.", when))
    write_sources(pipe, source(pipe, "a", "https://a.test/feed", region="NL"))
    assert pipe.run.main() == 0 and pipe.run.main() == 0
    assert len([a for a in pipe.common.load_all() if a["analysisType"] == "automatisch"]) == 1
    st = json.loads((pipe.root / "site/data/status.json").read_text())
    assert st["new"] == 0 and st["alreadyKnown"] == 1


def test_uitgevallen_bron_stopt_andere_bronnen_niet_en_wordt_gerapporteerd(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://a.test/feed"] = rss(("Phishing campagne tegen banken", "https://a.test/1", "Phishing.", when))
    write_sources(pipe, source(pipe, "kapot", "https://kapot.test/feed"), source(pipe, "a", "https://a.test/feed"))
    assert pipe.run.main() == 0
    st = json.loads((pipe.root / "site/data/status.json").read_text())
    states = {r["id"]: r["state"] for r in st["sources"]}
    assert states == {"kapot": "fout", "a": "ok"} and st["failed"] == 1 and st["ok"] == 1
    health = json.loads((pipe.root / "site/data/source-health.json").read_text())["sources"]
    assert health["kapot"]["failStreak"] == 1 and health["a"]["availability"] == "beschikbaar" and health["a"]["activity"] == "actief" and health["a"]["newTotal"] == 1


def day(n):
    return f"2026-12-{n:02d}T06:00:00+00:00"


def test_beschikbaarheid_en_activiteit_zijn_gescheiden(pipe):
    h = pipe.run.health
    rustig = {"id": "x", "state": "ok", "counts": {"found": 5, "kept": 0}, "newestItem": "2026-11-20T00:00:00Z"}
    data = {}
    for n in range(1, 10):  # 9 runs zonder bruikbaar bericht: technisch gezond, inhoudelijk rustig, nooit 'defect'
        data = h.update(data, [rustig], {}, day(n))
    e = data["sources"]["x"]
    assert (e["availability"], e["activity"], e["health"]) == ("beschikbaar", "rustig", "rustig")
    stil = {**rustig, "newestItem": "2026-06-01T00:00:00Z"}
    e = h.update(data, [stil], {}, day(10))["sources"]["x"]
    assert (e["availability"], e["activity"]) == ("beschikbaar", "stil")  # oud nieuws is activiteit, geen storing
    leeg = {"id": "z", "state": "ok", "counts": {"found": 0, "kept": 0}}
    data2 = {}
    for n in range(1, 8):
        data2 = h.update(data2, [leeg], {}, day(n))
    assert data2["sources"]["z"]["activity"] == "leeg" and data2["sources"]["z"]["availability"] == "beschikbaar"
    nuttig = {**rustig, "counts": {"found": 5, "kept": 2}}
    e = h.update(data, [nuttig], {"x": {"new": 2, "merged": 1}}, day(11))["sources"]["x"]
    assert e["activity"] == "actief" and e["newTotal"] == 2 and e["mergedTotal"] == 1 and len(e["history"]) <= h.HISTORY


def test_tijdelijke_storing_is_geen_structurele_uitval_en_herstel_is_automatisch(pipe):
    h = pipe.run.health
    ok = {"id": "x", "state": "ok", "counts": {"found": 3, "kept": 1}, "newestItem": "2026-12-10T00:00:00Z"}
    fout = {"id": "x", "state": "fout", "note": "Read timed out"}
    data = h.update({}, [ok], {}, day(1))
    data = h.update(data, [fout], {}, day(2))
    assert data["sources"]["x"]["availability"] == "tijdelijk gestoord" and data["sources"]["x"]["activity"] == "actief"
    data = h.update(data, [fout], {}, day(3))
    assert data["sources"]["x"]["availability"] == "tijdelijk gestoord"  # twee dagen: nog steeds geen uitval
    data = h.update(data, [fout], {}, day(4))
    assert data["sources"]["x"]["availability"] == "uitgevallen" and data["sources"]["x"]["health"] == "uitgevallen"
    data = h.update(data, [ok], {}, day(5))  # herstel
    e = data["sources"]["x"]
    assert (e["availability"], e["failStreak"], e["health"]) == ("beschikbaar", 0, "actief")
    nooit = h.update({}, [{"id": "n", "state": "fout", "note": "x"}], {}, day(1))
    assert nooit["sources"]["n"]["availability"] == "nog onbekend"  # één mislukte eerste poging is nog geen oordeel
    for n in range(2, 5):
        nooit = h.update(nooit, [{"id": "n", "state": "fout", "note": "x"}], {}, day(n))
    assert nooit["sources"]["n"]["availability"] == "nog niet werkend"


def test_403_wordt_niet_dagelijks_opnieuw_geprobeerd_en_niet_omzeild(pipe, net):
    from datetime import datetime
    h = pipe.run.health
    data = h.update({}, [{"id": "y", "state": "fout", "note": "403 Client Error: Forbidden for url: https://x"}], {}, day(1))
    e = data["sources"]["y"]
    assert e["blocked"] and e["availability"] == "geblokkeerd"
    src = [{"id": "y"}]
    t = lambda n: datetime.fromisoformat(day(n))
    assert h.skip_list(data, src, t(2)) and "403" in h.skip_list(data, src, t(2))["y"]  # volgende dag: overgeslagen
    assert h.skip_list(data, src, t(7)) and not h.skip_list(data, src, t(9))  # na een week weer één poging
    # in de pipeline: de tweede run doet geen aanvraag naar de geblokkeerde bron en telt hem niet als storing
    net.feeds["https://a.test/feed"] = rss(("Ransomware nieuws", "https://a.test/1", "Ransomware.", now_rfc(pipe)))
    write_sources(pipe, source(pipe, "y", "https://blocked.test/feed"), source(pipe, "a", "https://a.test/feed"))
    import requests
    resp = requests.Response()
    resp.status_code = 403

    def blocked(url, timeout=25):
        net.calls.append(url)
        raise requests.HTTPError("403 Client Error: Forbidden for url: " + url, response=resp)

    ok_get = pipe.collect.get
    pipe.collect.get = lambda url, timeout=25: ok_get(url, timeout) if "a.test" in url else blocked(url, timeout)
    assert pipe.run.main() == 0
    first = len([c for c in net.calls if "blocked.test" in c])
    assert first >= 1
    assert pipe.run.main() == 0
    assert len([c for c in net.calls if "blocked.test" in c]) == first  # geen nieuwe aanvraag
    st = json.loads((pipe.root / "site/data/status.json").read_text())
    row = next(r for r in st["sources"] if r["id"] == "y")
    assert row["state"] == "overgeslagen" and "403" in row["note"] and st["failed"] == 0
    health = json.loads((pipe.root / "site/data/source-health.json").read_text())["sources"]["y"]
    assert health["runs"] == 1 and health["availability"] == "geblokkeerd"  # overgeslagen run telt niet mee


def test_langdurig_uitgevallen_bron_wordt_minder_vaak_geprobeerd(pipe):
    from datetime import datetime
    h = pipe.run.health
    data = {}
    for n in range(1, 8):
        data = h.update(data, [{"id": "k", "state": "fout", "note": "Connection refused"}], {}, day(n))
    assert data["sources"]["k"]["failStreak"] == 7
    t = lambda n: datetime.fromisoformat(day(n))
    assert h.skip_list(data, [{"id": "k"}], t(8)) and not h.skip_list(data, [{"id": "k"}], t(10))


def test_monitoringfout_laat_run_niet_mislukken(pipe, net, monkeypatch):
    net.feeds["https://a.test/feed"] = rss(("Malware campagne", "https://a.test/1", "Malware.", now_rfc(pipe)))
    write_sources(pipe, source(pipe, "a", "https://a.test/feed"))
    monkeypatch.setattr(pipe.run.health, "update", lambda *a, **k: 1 / 0)
    assert pipe.run.main() == 0
    assert any("Bronmonitoring" in e for e in json.loads((pipe.root / "site/data/status.json").read_text())["errors"])


def test_bestaande_msrc_bundels_werken_naast_nieuwe_bronnen(pipe, net):
    from conftest import MSRC
    when = now_rfc(pipe)
    net.feeds["https://msrc.test/feed"] = rss(*[(f"Chromium CVE-2026-{n}: Use after free in Google Chrome", f"{MSRC}CVE-2026-{n}", "This CVE was assigned by Chrome.", when) for n in (1001, 1002)])
    net.feeds["https://edpb.test/feed"] = rss(("GDPR fine for data breach", "https://edpb.test/1", "Personal data.", when))
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True), source(pipe, "edpb", "https://edpb.test/feed", region="EU"))
    assert pipe.run.main() == 0
    arts = pipe.common.load_all()
    assert len([a for a in arts if a.get("kind") == "bundel"]) == 1 and any(a["region"] == "EU" for a in arts)
    assert json.loads((pipe.root / "site/data/status.json").read_text())["msrc"]["bundles"] == 1


def test_tijdbudget_beschermt_de_workflow_tegen_trage_bronnen(pipe, net, monkeypatch):
    when = now_rfc(pipe)
    for n in "abc":
        net.feeds[f"https://{n}.test/feed"] = rss((f"Ransomware bericht {n}", f"https://{n}.test/1", "Ransomware.", when))
    ticks = iter(range(0, 10000, 400))  # elke monotonic()-aanroep "kost" 400 seconden
    monkeypatch.setattr("time.monotonic", lambda: next(ticks))
    items, status = pipe.collect.collect([source(pipe, n, f"https://{n}.test/feed") for n in "abc"], 72, budget=900)
    states = {r["id"]: r["state"] for r in status}
    assert states["a"] == "ok" and "overgeslagen" in states.values()
    assert all("tijdbudget" in r["note"] for r in status if r["state"] == "overgeslagen")
    assert all(r["state"] != "fout" for r in status)  # overgeslagen is geen storing en telt niet als mislukte bron


def test_bronnendocument_komt_overeen_met_de_configuratie():
    """docs/fase2-bronnen.md moet precies de bronnen uit sources.json bevatten (elke bron één keer, juiste aantallen)."""
    import re
    src = json.loads((ROOT / "pipeline" / "sources.json").read_text())
    doc = (ROOT / "docs" / "fase2-bronnen.md").read_text()
    rows = [r for r in doc.splitlines() if r.startswith("| ") and not r.startswith("| Bron") and not r.startswith("|---")]
    assert [r.split("|")[2].strip() for r in rows] == [s["id"] for s in src]
    assert f"Overzicht van alle {len(src)} bronnen" in doc
    totals = sum(int(m) for m in re.findall(r"^- \*\*.+\*\*: (\d+)$", doc, re.M))
    assert totals == len(src)
    for s in src:  # classificatie sluit aan op de configuratie
        row = next(r for r in rows if r.split("|")[2].strip() == s["id"])
        if s.get("validation") == "geblokkeerd":
            assert "403" in row
        if s.get("validation") == "indirect":
            assert "theoretisch" in row
