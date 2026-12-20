"""Hele pipeline zonder internet (nagemaakte feeds en een nagemaakte Claude API), in een tijdelijke map."""
import json

from conftest import MSRC, now_rfc, rss, source, write_sources


def feeds_ab(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://a.test/feed"] = rss(("Fortinet firewall zero-day CVE-2026-99999 actively exploited", "https://a.test/1?utm_source=x", "Attackers exploit it.", when),
                                           ("Old story about ransomware", "https://a.test/old", "old", "Mon, 05 Jan 2026 10:00:00 +0000"))
    net.feeds["https://b.test/feed"] = rss(("Attackers exploit Fortinet CVE-2026-99999", "https://b.test/9", "<script>alert(1)</script>Exploited in the wild.", when),
                                           ("Gemeente meldt datalek na phishing", "https://b.test/2", "Een Nederlandse gemeente meldt een datalek.", when),
                                           ("Recept voor appeltaart", "https://b.test/3", "Lekker.", when))
    net.epss["CVE-2026-99999"] = 0.42
    net.nvd["CVE-2026-99999"] = (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    write_sources(pipe, source(pipe, "a", "https://a.test/feed"), source(pipe, "b", "https://b.test/feed", filter=True, region="NL"),
                  source(pipe, "c", "https://c.test/feed"))


def test_verzamelen_ontdubbelen_en_scoren(pipe, net):
    feeds_ab(pipe, net)
    assert pipe.run.main() == 0
    status = json.loads((pipe.root / "site/data/status.json").read_text())
    arts = pipe.common.load_all()
    auto = [a for a in arts if a["analysisType"] == "automatisch"]
    assert status["ok"] == 2 and status["failed"] == 1  # een falende bron stopt de rest niet
    assert len(auto) == 2  # ontdubbeld; oud en irrelevant weggefilterd
    forti = next(a for a in auto if a["cves"])
    assert len(forti["sources"]) == 2 and forti["priority"] == "Kritiek"
    assert forti["severity"]["cvss"] == 9.8 and forti["severity"]["vector"].startswith("CVSS:3.1") and forti["likelihood"]["epss"] == 0.42
    assert "<script>" not in json.dumps(arts)
    leak = next(a for a in auto if "datalek" in a["title"])
    assert {"datalekken", "overheid"} <= set(leak["categories"]) and leak["priority"] == "Hoog"


def test_tweede_run_maakt_niets_dubbel(pipe, net):
    feeds_ab(pipe, net)
    assert pipe.run.main() == 0
    first = pipe.common.load_all()
    assert pipe.run.main() == 0 and len(pipe.common.load_all()) == len(first)


def test_handgeschreven_artikelen_blijven_ongewijzigd(pipe, net):
    before = {i: (pipe.root / "site/data/articles" / f"{i}.json").read_bytes() for i in pipe.hand}
    feeds_ab(pipe, net)
    assert pipe.run.main() == 0
    assert all((pipe.root / "site/data/articles" / f"{i}.json").read_bytes() == b for i, b in before.items())


def test_ai_route_verwijdert_verzonnen_links_en_cves(pipe, net, monkeypatch):
    feeds_ab(pipe, net)
    assert pipe.run.main() == 0
    hand = next(a for a in pipe.common.load_all() if a["analysisType"] == "handmatig")
    sample = json.loads((pipe.root / "site/data/articles" / f"{hand['id']}.json").read_text())["analysis"]
    doc = "https://learn.microsoft.com/echt"

    def fake_call(body):
        if "tools" in body:
            return {"stop_reason": "end_turn", "content": [{"type": "web_search_tool_result", "content": [{"url": doc, "title": "Echt"}]}, {"type": "text", "text": "notities"}]}
        data = json.loads(json.dumps(sample))
        data.pop("docs", None)
        for m in data["measures"]:
            m.pop("verified", None)
        data["measures"][0]["docUrl"], data["measures"][1]["docUrl"] = doc, "https://learn.microsoft.com/verzonnen"
        data["technical"]["cves"] = ["CVE-2026-99999", "CVE-2000-0001"]
        data.update(title="AI-titel", summary="s", eventDate="", categories=["kwetsbaarheden"], legalStatus="niet van toepassing", priority="Kritiek", priorityReason="r",
                    relevance={"score": 3, "reason": "r", "microsoft": False, "nl": False, "eu": False, "government": False}, impact="i", actionRequired=True)
        assert set(data) == set(pipe.analyze.SCHEMA["properties"]), set(data) ^ set(pipe.analyze.SCHEMA["properties"])
        return {"stop_reason": "end_turn", "content": [{"type": "text", "text": json.dumps(data)}]}

    monkeypatch.setattr(pipe.analyze, "call", fake_call)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setenv("ENABLE_SEARCH", "0")
    monkeypatch.setenv("MAX_ANALYSES", "1")
    assert pipe.run.main() == 0
    x = next(a for a in pipe.common.load_all() if a["analysisType"] == "ai")["analysis"]
    assert x["measures"][0]["verified"] and x["measures"][0]["docUrl"] == doc
    assert not x["measures"][1]["verified"] and x["measures"][1]["docUrl"] == ""
    assert x["technical"]["cves"] == ["CVE-2026-99999"]


def msrc_feed(pipe, net, *entries):
    when = now_rfc(pipe)
    net.feeds["https://msrc.test/feed"] = rss(*[(t, MSRC + c, x, when) for c, t, x in entries])
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True))


def test_msrc_door_de_hele_pipeline(pipe, net):
    msrc_feed(pipe, net, ("CVE-2026-7001", "Chromium CVE-2026-7001: Use after free in Canvas in Google Chrome", "This CVE was assigned by Chrome."),
              ("CVE-2026-7002", "Chromium CVE-2026-7002: Heap overflow in WebRTC in Google Chrome", "This CVE was assigned by Chrome."),
              ("CVE-2026-7003", "CVE-2026-7003 Windows Kernel Elevation of Privilege Vulnerability", "Windows issue."))
    assert pipe.run.main() == 0
    arts = pipe.common.load_all()
    bundle = next(a for a in arts if a.get("kind") == "bundel")
    assert {i["cve"] for i in bundle["bundle"]["items"]} == {"CVE-2026-7001", "CVE-2026-7002"}  # Windows blijft los, Chromium gebundeld
    assert [a["title"] for a in arts if "CVE-2026-7003" in a["title"]] and not [a for a in arts if "CVE-2026-7001" in a["title"]]
    assert len(arts) == 4 + 2  # 4 handgeschreven + bundel + los Windows-bericht
    assert json.loads((pipe.root / "site/data/status.json").read_text())["msrc"]["bundles"] == 1
    assert pipe.run.main() == 0 and len(pipe.common.load_all()) == len(arts)  # tweede run: niets dubbel


def test_kev_na_bundelen_publiceert_alsnog_los_via_de_pipeline(pipe, net):
    entries = [("CVE-2026-7001", "Chromium CVE-2026-7001: Use after free in Canvas in Google Chrome", "This CVE was assigned by Chrome.")]
    msrc_feed(pipe, net, *entries)
    assert pipe.run.main() == 0
    assert not [a for a in pipe.common.load_all() if a["title"].startswith("Chromium")]
    net.kev = ["CVE-2026-7001"]  # CISA zet de CVE later op de KEV-lijst, zonder nieuw nieuwsbericht
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True),
                  {"id": "cisa-kev", "name": "KEV", "url": "https://kev.test", "feed": "https://www.cisa.gov/known_exploited_vulnerabilities.json", "type": "kev",
                   "region": "INT", "reliability": 5, "primary": True, "enabled": True})
    assert pipe.run.main() == 0
    arts = pipe.common.load_all()
    cve_articles = [a for a in arts if a.get("kind") != "bundel" and "CVE-2026-7001" in a["cves"]]
    assert len(cve_articles) == 1, [a["title"] for a in cve_articles]  # precies één los bericht, geen dubbele publicatie
    assert pipe.run.main() == 0 and len([a for a in pipe.common.load_all() if a.get("kind") != "bundel" and "CVE-2026-7001" in a["cves"]]) == 1


def test_bundelfout_laat_verzameling_niet_mislukken(pipe, net, monkeypatch):
    feeds_ab(pipe, net)

    def boom(*a, **k):
        raise RuntimeError("kapot")

    monkeypatch.setattr(pipe.run.msrc, "bundle", boom)
    assert pipe.run.main() == 0
    assert any("MSRC-bundeling" in e for e in json.loads((pipe.root / "site/data/status.json").read_text())["errors"])
