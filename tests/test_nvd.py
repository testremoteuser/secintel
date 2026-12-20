"""NVD/EPSS-verversing: robuust bij fouten, geen dubbele aanvragen, bestaande gegevens blijven behouden."""
import json

import requests

from conftest import now_rfc, rss, source, write_sources

V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class Resp:
    def __init__(self, status=200, js=None, headers=None):
        self.status_code, self._js, self.headers = status, js, headers or {}

    def json(self):
        return self._js

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


def nvd_body(score=7.5, vector=V):
    return {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "vectorString": vector}}]}}}]}


def script(monkeypatch, collect, handler):
    """Vervangt collect.get door handler(url, n) -> Resp of exception; telt de aanvragen per URL. Alle wachttijden worden vastgelegd."""
    calls, sleeps = [], []

    def fake(url, timeout=25):
        calls.append(url)
        out = handler(url, calls.count(url))
        if isinstance(out, Exception):
            raise out
        out.raise_for_status()
        return out

    monkeypatch.setattr(collect, "get", fake)
    monkeypatch.setattr("time.sleep", lambda s: sleeps.append(s))
    return calls, sleeps


def item(cve, **kw):
    return {"cve": cve, "cvss": None, "cvssVector": None, "epss": None, "kev": False, "exploited": False, "published": "2026-12-19T10:00:00+01:00", **kw}


def test_tijdelijke_fout_wordt_herhaald_met_wachttijd(pipe, monkeypatch):
    c = pipe.collect
    calls, sleeps = script(monkeypatch, c, lambda u, n: Resp(503) if n < 3 else Resp(js=nvd_body(8.1)))
    status, data = c.Nvd().lookup("CVE-2026-1")
    assert status == "ok" and data["cvss"] == 8.1 and len(calls) == 3
    assert sleeps[:2] == [5, 15]  # oplopende wachttijd voor elke herhaling


def test_retry_after_wordt_gerespecteerd_en_begrensd(pipe, monkeypatch):
    c = pipe.collect
    calls, sleeps = script(monkeypatch, c, lambda u, n: Resp(429, headers={"Retry-After": "20"}) if n == 1 else Resp(js=nvd_body()))
    assert c.Nvd().lookup("CVE-2026-1")[0] == "ok" and sleeps[0] == 20
    calls, sleeps = script(monkeypatch, c, lambda u, n: Resp(429, headers={"Retry-After": "9999"}) if n == 1 else Resp(js=nvd_body()))
    c.Nvd().lookup("CVE-2026-2")
    assert sleeps[0] == 60


def test_timeout_na_drie_pogingen_is_fout_zonder_crash(pipe, monkeypatch):
    c = pipe.collect
    calls, sleeps = script(monkeypatch, c, lambda u, n: requests.Timeout("traag"))
    nvd = c.Nvd()
    assert nvd.lookup("CVE-2026-1")[0] == "fout" and len(calls) == 3 and nvd.errors


def test_403_wordt_niet_herhaald_en_stopt_verdere_aanvragen(pipe, monkeypatch):
    c = pipe.collect
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(403))
    nvd = c.Nvd()
    assert nvd.lookup("CVE-2026-1")[0] == "fout" and len(calls) == 1 and nvd.stopped
    assert nvd.lookup("CVE-2026-2")[0] == "overgeslagen" and len(calls) == 1


def test_circuit_breaker_na_drie_mislukte_cves(pipe, monkeypatch):
    c = pipe.collect
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(404))
    nvd = c.Nvd()
    for n in range(6):
        nvd.lookup(f"CVE-2026-{n}")
    assert len(calls) == 3 and nvd.stopped and any("gestopt" in e for e in nvd.errors)


def test_geen_dubbele_aanvragen_en_budget(pipe, monkeypatch):
    c = pipe.collect
    calls, sleeps = script(monkeypatch, c, lambda u, n: Resp(js=nvd_body()))
    nvd = c.Nvd(budget=2)
    for cve in ("CVE-2026-1", "CVE-2026-1", "CVE-2026-2", "CVE-2026-2", "CVE-2026-3"):
        nvd.lookup(cve)
    assert len(calls) == 2 and nvd.lookup("CVE-2026-3")[0] == "overgeslagen"
    assert sleeps == [6.5, 6.5]  # pauze na elke echte aanvraag


def test_lege_respons_laat_bestaande_gegevens_staan(pipe, monkeypatch):
    c = pipe.collect
    script(monkeypatch, c, lambda u, n: Resp(js={"vulnerabilities": []}) if "nvd" in u else Resp(js={"data": []}))
    its = [item("CVE-2026-1", cvss=5.0, cvssVector="v", epss=0.3), item("CVE-2026-2", epss=0.2)]
    assert c.refresh_items(its) == []
    assert (its[0]["cvss"], its[0]["cvssVector"], its[0]["epss"]) == (5.0, "v", 0.3)  # niets overschreven
    assert its[1]["cvss"] is None and its[1]["epss"] == 0.2 and its[1]["nvdChecked"]  # lege NVD: onthouden


def test_lege_nvd_wordt_binnen_een_dag_niet_opnieuw_gevraagd(pipe, monkeypatch):
    c = pipe.collect
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(js={"vulnerabilities": []}) if "nvd" in u else Resp(js={"data": []}))
    its = [item("CVE-2026-1")]
    c.refresh_items(its)
    n = len([u for u in calls if "nvd" in u])
    c.refresh_items(its)  # volgende run, zelfde items (nvdChecked is bewaard in het item)
    assert len([u for u in calls if "nvd" in u]) == n == 1
    its[0]["nvdChecked"] = "2020-01-01T00:00:00+01:00"  # ouder dan 24 uur: opnieuw proberen
    c.refresh_items(its)
    assert len([u for u in calls if "nvd" in u]) == 2


def test_volgorde_kev_misbruik_epss_nieuwste(pipe, monkeypatch):
    c = pipe.collect
    its = [item("CVE-2026-1", epss=0.9), item("CVE-2026-2", exploited=True), item("CVE-2026-3", kev=True), item("CVE-2026-4", epss=0.1),
           item("CVE-2026-5", epss=0.1, published="2026-12-20T10:00:00+01:00")]
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(js={"vulnerabilities": []}) if "nvd" in u else Resp(js={"data": []}))
    c.refresh_items(its, nvd_limit=10)
    order = [u.split("cveId=")[1] for u in calls if "nvd" in u]
    assert order == ["CVE-2026-3", "CVE-2026-2", "CVE-2026-1", "CVE-2026-5", "CVE-2026-4"]


def test_nvd_limiet_per_run(pipe, monkeypatch):
    c = pipe.collect
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(js=nvd_body()) if "nvd" in u else Resp(js={"data": []}))
    its = [item(f"CVE-2026-{n}") for n in range(8)]
    c.refresh_items(its, nvd_limit=3)
    assert len([u for u in calls if "nvd" in u]) == 3 and sum(i["cvss"] is not None for i in its) == 3


def test_epss_fout_laat_nvd_en_bestaande_epss_ongemoeid(pipe, monkeypatch):
    c = pipe.collect
    script(monkeypatch, c, lambda u, n: Resp(js=nvd_body(6.0)) if "nvd" in u else requests.ConnectionError("weg"))
    its = [item("CVE-2026-1", epss=0.4)]
    errs = c.refresh_items(its)
    assert its[0]["epss"] == 0.4 and its[0]["cvss"] == 6.0 and any(e.startswith("EPSS") for e in errs)


def test_onverwachte_nvd_vorm_geen_crash(pipe, monkeypatch):
    c = pipe.collect
    script(monkeypatch, c, lambda u, n: Resp(js={"iets": "anders"}) if "nvd" in u else Resp(js={"data": []}))
    its = [item("CVE-2026-1")]
    assert c.refresh_items(its) == [] and its[0]["cvss"] is None  # ontbrekend 'vulnerabilities' is gewoon leeg


def test_enrich_vraagt_alleen_cves_zonder_cvss_en_deelt_client(pipe, monkeypatch):
    c = pipe.collect
    calls, _ = script(monkeypatch, c, lambda u, n: Resp(js=nvd_body(7.0)) if "nvd" in u else Resp(js={"data": []}))
    have = {"cves": ["CVE-2026-1"], "severity": {"cvss": 5.0}, "likelihood": {}}
    new = {"cves": ["CVE-2026-2"], "severity": {}, "likelihood": {}}
    nvd = c.Nvd()
    c.enrich_cves([have, new], nvd=nvd)
    assert [u.split("cveId=")[1] for u in calls if "nvd" in u] == ["CVE-2026-2"] and have["severity"]["cvss"] == 5.0 and new["severity"]["vector"] == V
    # dezelfde CVE later via de bundelitems: geen tweede aanvraag, dankzij de gedeelde client
    its = [item("CVE-2026-2")]
    c.refresh_items(its, nvd=nvd)
    assert len([u for u in calls if "nvd" in u]) == 1 and its[0]["cvss"] == 7.0


def test_pipeline_slaagt_als_nvd_en_epss_volledig_uitvallen(pipe, net, monkeypatch):
    when = now_rfc(pipe)
    net.feeds["https://msrc.test/feed"] = rss(*[(f"Chromium CVE-2026-{n}: x in Google Chrome", f"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-{n}", "Chrome.", when) for n in (1001, 1002)])
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True))
    original = net.__call__

    def broken(url, timeout=25):
        if "nvd.nist" in url or "first.org" in url:
            raise requests.ConnectionError("down")
        return original(url, timeout)

    monkeypatch.setattr(pipe.collect, "get", broken)
    assert pipe.run.main() == 0
    status = json.loads((pipe.root / "site/data/status.json").read_text())
    assert any("NVD" in e or "EPSS" in e for e in status["errors"])
    arts = pipe.common.load_all()
    assert len([a for a in arts if a.get("kind") == "bundel"]) == 1  # bundeling gaat gewoon door
    it = next(a for a in arts if a.get("kind") == "bundel")["bundle"]["items"][0]
    assert it["cvss"] is None and it["epss"] is None  # niets verzonnen
