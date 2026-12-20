"""Gedeelde testomgeving. Elke test krijgt een eigen tijdelijke kopie van de pipeline; er wordt nooit iets buiten
die map geschreven. De echte gegevens in site/data worden alleen gelezen (voor de handgeschreven artikelen)."""
import json, shutil, sys
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODULES = ("common", "collect", "analyze", "translate", "msrc", "health", "run", "seed")
MSRC = "https://msrc.microsoft.com/update-guide/vulnerability/"


def _purge():
    for name in MODULES:
        sys.modules.pop(name, None)


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    """Pipeline-modules geladen uit een tijdelijke kopie, met alleen de vier handgeschreven artikelen als gegevens."""
    shutil.copytree(ROOT / "pipeline", tmp_path / "pipeline", ignore=shutil.ignore_patterns("__pycache__"))
    _purge()
    monkeypatch.syspath_prepend(str(tmp_path / "pipeline"))
    import analyze, collect, common, msrc, run  # noqa: E402
    assert str(common.DATA).startswith(str(tmp_path)), "testomgeving wijst naar echte gegevens"
    real = ROOT / "site" / "data"
    index = json.loads((real / "index.json").read_text())["articles"]
    hand = [json.loads((real / "articles" / f"{a['id']}.json").read_text()) for a in index if a["analysisType"] == "handmatig"]
    assert len(hand) == 4
    common.save_all(hand)
    monkeypatch.setattr("time.sleep", lambda s: None)  # NVD-wachttijd overslaan
    yield SimpleNamespace(root=tmp_path, common=common, collect=collect, analyze=analyze, msrc=msrc, run=run, hand=sorted(a["id"] for a in hand))
    _purge()


class Net:
    """Nagebootst internet: feeds, EPSS, NVD en de CISA KEV-lijst."""

    def __init__(self):
        self.feeds, self.epss, self.nvd, self.kev, self.calls = {}, {}, {}, [], []

    class Response:
        def __init__(self, content=b"", js=None):
            self.content, self._js, self.status_code = content, js, 200
            self.text = content.decode() if isinstance(content, bytes) else ""
            self.headers = {"content-type": "text/html"}

        def json(self):
            return self._js

    def __call__(self, url, timeout=25):
        self.calls.append(url)
        R = self.Response
        if url in self.feeds:
            return R(self.feeds[url])
        if "known_exploited" in url:
            return R(js={"vulnerabilities": [{"cveID": c, "vendorProject": "Microsoft", "product": "X", "dateAdded": "2026-12-19",
                                              "vulnerabilityName": "n", "shortDescription": "d", "requiredAction": "a"} for c in self.kev]})
        if "first.org" in url:
            wanted = url.split("cve=")[1].split(",")
            return R(js={"data": [{"cve": c, "epss": str(self.epss[c])} for c in wanted if c in self.epss]})
        if "nvd.nist" in url:
            cve = url.split("cveId=")[1]
            if cve not in self.nvd:
                return R(js={"vulnerabilities": []})
            score, vector = self.nvd[cve]
            data = {"baseScore": score, **({"vectorString": vector} if vector else {})}
            return R(js={"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": data}]}}}]})
        raise RuntimeError("onbereikbaar")


@pytest.fixture
def net(pipe, monkeypatch):
    n = Net()
    monkeypatch.setattr(pipe.collect, "get", n)
    monkeypatch.setattr(pipe.collect, "allowed", lambda url: True)
    monkeypatch.setattr(pipe.collect, "page_text", lambda url, limit=12000: "")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("TRANSLATE", raising=False)
    return n


def rss(*items):
    body = "".join(f"<item><title>{t}</title><link>{u}</link><pubDate>{d}</pubDate><description>{x}</description></item>" for t, u, x, d in items)
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>t</title>{body}</channel></rss>".encode()


def source(pipe, ident, feed, **extra):
    return {"id": ident, "name": ident.upper(), "url": f"https://{ident}.test", "feed": feed, "type": "rss", "region": "INT",
            "reliability": 4, "primary": False, "enabled": True, **extra}


def write_sources(pipe, *sources):
    (pipe.root / "pipeline" / "sources.json").write_text(json.dumps(list(sources)))


def now_rfc(pipe):
    return format_datetime(pipe.common.now())
