"""Test de hele pipeline zonder internet: nagemaakte feeds en een nagemaakte Claude API.
Gebruik: python tests/test_pipeline.py  (werkt op een tijdelijke kopie)."""
import json, os, shutil, sys, tempfile
from email.utils import format_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp())
shutil.copytree(ROOT / "pipeline", tmp / "pipeline")
shutil.copytree(ROOT / "site", tmp / "site")
sys.path.insert(0, str(tmp / "pipeline"))
import analyze, collect, common, run  # noqa: E402

now = common.now()
when = format_datetime(now)


def rss(*items):
    body = "".join(f"<item><title>{t}</title><link>{u}</link><pubDate>{d}</pubDate><description>{x}</description></item>" for t, u, x, d in items)
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>t</title>{body}</channel></rss>".encode()


FEEDS = {
    "https://a.test/feed": rss(("Fortinet firewall zero-day CVE-2026-99999 actively exploited", "https://a.test/1?utm_source=x", "Attackers exploit it.", when),
                               ("Old story about ransomware", "https://a.test/old", "old", "Mon, 05 Jan 2026 10:00:00 +0000")),
    "https://b.test/feed": rss(("Attackers exploit Fortinet CVE-2026-99999", "https://b.test/9", "<script>alert(1)</script>Exploited in the wild.", when),
                               ("Gemeente meldt datalek na phishing", "https://b.test/2", "Een Nederlandse gemeente meldt een datalek.", when),
                               ("Recept voor appeltaart", "https://b.test/3", "Lekker.", when)),
}


class R:
    def __init__(self, content=b"", code=200, js=None):
        self.content, self.status_code, self._js = content, code, js
        self.text = content.decode()
        self.headers = {"content-type": "text/html"}

    def json(self):
        return self._js


def fake_get(url, timeout=25):
    if url in FEEDS:
        return R(FEEDS[url])
    if "first.org" in url:
        return R(js={"data": [{"cve": "CVE-2026-99999", "epss": "0.42"}]})
    if "nvd.nist" in url:
        return R(js={"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]})
    raise RuntimeError("onbereikbaar")


collect.get = fake_get
collect.allowed = lambda url: True
collect.page_text = lambda url, limit=12000: ""
src = lambda i, u, **kw: {"id": i, "name": i.upper(), "url": f"https://{i}.test", "feed": u, "type": "rss", "region": "INT", "reliability": 4, "primary": False, "enabled": True, **kw}
(tmp / "pipeline" / "sources.json").write_text(json.dumps([src("a", "https://a.test/feed"), src("b", "https://b.test/feed", filter=True, region="NL"), src("c", "https://c.test/feed")]))

os.environ.pop("ANTHROPIC_API_KEY", None)
assert run.main() == 0
status = json.loads((tmp / "site/data/status.json").read_text())
arts = common.load_all()
auto = [a for a in arts if a["analysisType"] == "automatisch"]
assert status["ok"] == 2 and status["failed"] == 1, status
assert len(auto) == 2, [a["title"] for a in auto]  # ontdubbeld, oud en irrelevant weggefilterd
forti = next(a for a in auto if a["cves"])
assert len(forti["sources"]) == 2 and forti["priority"] == "Kritiek" and forti["severity"]["cvss"] == 9.8 and forti["likelihood"]["epss"] == 0.42, forti
assert "<script>" not in json.dumps(arts)
leak = next(a for a in auto if "datalek" in a["title"])
assert {"datalekken", "overheid"} <= set(leak["categories"]) and leak["priority"] == "Hoog"
assert run.main() == 0 and len(common.load_all()) == len(arts), "tweede run mag niets dubbel maken"

# AI-route met nagemaakte API: verzonnen links en CVE's moeten worden verwijderd
sample = json.loads((tmp / "site/data/articles").joinpath(next(a["id"] for a in arts if a["analysisType"] == "handmatig") + ".json").read_text())["analysis"]
DOC = "https://learn.microsoft.com/echt"


def fake_call(body):
    if "tools" in body:
        return {"stop_reason": "end_turn", "content": [{"type": "web_search_tool_result", "content": [{"url": DOC, "title": "Echt"}]}, {"type": "text", "text": "notities"}]}
    data = json.loads(json.dumps(sample))
    data.pop("docs")
    for m in data["measures"]:
        m.pop("verified")
    data["measures"][0]["docUrl"], data["measures"][1]["docUrl"] = DOC, "https://learn.microsoft.com/verzonnen"
    data["technical"]["cves"] = ["CVE-2026-99999", "CVE-2000-0001"]
    data.update(title="AI-titel", summary="s", eventDate="", categories=["kwetsbaarheden"], legalStatus="niet van toepassing", priority="Kritiek", priorityReason="r",
                relevance={"score": 3, "reason": "r", "microsoft": False, "nl": False, "eu": False, "government": False}, impact="i", actionRequired=True)
    assert set(data) == set(analyze.SCHEMA["properties"]), set(data) ^ set(analyze.SCHEMA["properties"])
    return {"stop_reason": "end_turn", "content": [{"type": "text", "text": json.dumps(data)}]}


analyze.call = fake_call
os.environ.update(ANTHROPIC_API_KEY="test", ENABLE_SEARCH="0", MAX_ANALYSES="1")
assert run.main() == 0
ai = next(a for a in common.load_all() if a["analysisType"] == "ai")
x = ai["analysis"]
assert x["measures"][0]["verified"] and x["measures"][0]["docUrl"] == DOC
assert not x["measures"][1]["verified"] and x["measures"][1]["docUrl"] == ""
assert x["technical"]["cves"] == ["CVE-2026-99999"]
print("ALLE TESTS GESLAAGD")
shutil.rmtree(tmp)
