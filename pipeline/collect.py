"""Stap 1-3: bronnen controleren, publicaties ophalen, datum controleren."""
import calendar, html, re
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import feedparser
import requests

from common import CVE_RX, REVIEW_RX, SECURITY_RX, USER_AGENT, iso, now, parse_iso

session = requests.Session()
session.headers["User-Agent"] = USER_AGENT
_robots = {}


def get(url, timeout=25):
    r = session.get(url, timeout=timeout)
    r.raise_for_status()
    return r


def allowed(url):
    p = urlsplit(url)
    base = f"{p.scheme}://{p.netloc}"
    if base not in _robots:
        rp = RobotFileParser()
        try:
            r = session.get(base + "/robots.txt", timeout=10)
            rp.parse(r.text.splitlines() if r.status_code == 200 else [])
        except requests.RequestException:
            rp.parse([])
        _robots[base] = rp
    return _robots[base].can_fetch(USER_AGENT, url)


def clean(text):
    text = re.sub(r"(?is)<(script|style|nav|footer|header|aside|form)[^>]*>.*?</\1>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()


def discover_feed(page_url):
    """Zoek de feed die een website zelf aankondigt."""
    if not allowed(page_url):
        return None
    for tag in re.findall(r"(?i)<link\b[^>]*>", get(page_url).text):
        if re.search(r'type=["\']application/(rss|atom)\+xml', tag, re.I):
            m = re.search(r'href=["\']([^"\']+)', tag, re.I)
            if m:
                return urljoin(page_url, html.unescape(m.group(1)))
    return None


def parse_feed(url):
    parsed = feedparser.parse(get(url).content)
    if not parsed.entries and (parsed.bozo or not parsed.get("version")):
        raise ValueError("geen geldige RSS/Atom-feed")
    return parsed.entries


ODD_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})\s*[A-Za-z]{0,5}\s*(\d{2}):(\d{2})(?::(\d{2}))?\s*([+-]\d{2})(\d{2})?")


def odd_date(text):
    """Leest datums zoals '2025-12-16CET13:29:41 +0100' (geen geldige RFC 822, maar wel eenduidig; zo publiceert o.a. het
    Digital Trust Center). Geeft None als de datum niet eenduidig is: zonder betrouwbare datum nemen we niets op."""
    m = ODD_DATE.search(text or "")
    if not m:
        return None
    y, mo, d, h, mi, sec, oh, om = m.groups()
    try:
        local = datetime(int(y), int(mo), int(d), int(h), int(mi), int(sec or 0), tzinfo=timezone(timedelta(hours=int(oh), minutes=(1 if int(oh) >= 0 else -1) * int(om or 0))))
    except ValueError:
        return None
    return iso(local.astimezone(timezone.utc))


def entry_to_item(e):
    t = e.get("published_parsed") or e.get("updated_parsed")
    published = iso(datetime.fromtimestamp(calendar.timegm(t), timezone.utc)) if t else odd_date(e.get("published") or e.get("updated"))
    body = e.get("content", [{}])[0].get("value") or e.get("summary", "")
    return {"title": clean(e.get("title", "")), "url": e.get("link", ""), "published": published, "text": clean(body)[:6000]}


REVIEW = []  # grensgevallen van gefilterde bronnen: handmatig te beoordelen, geen artikel
KEV_IDS = set()  # alle CVE's in de CISA KEV-catalogus van de laatste run (niet alleen het recente venster)


def fetch_kev(source):
    items = []
    catalogue = get(source["feed"]).json()["vulnerabilities"]
    KEV_IDS.update(v["cveID"].upper() for v in catalogue)
    for v in catalogue:
        ransom = " Gebruikt in ransomwarecampagnes." if v.get("knownRansomwareCampaignUse") == "Known" else ""
        items.append({
            "title": f"{v['cveID']}: actief misbruikt - {v['vendorProject']} {v['product']}",
            "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            "published": v["dateAdded"] + "T12:00:00Z",
            "text": f"{v['vulnerabilityName']}. {v['shortDescription']} Vereiste actie volgens CISA: {v['requiredAction']}{ransom}",
            "kev": True})
    return items


def fetch_source(source):
    """Geeft (items, gebruikte_feed, opmerking). Gooit een fout als de bron niet leesbaar is."""
    if source["type"] == "kev":
        return fetch_kev(source), source["feed"], ""
    feed, error = source.get("feed"), None
    for candidate in [f for f in [feed, *source.get("fallbackFeeds", [])] if f]:
        try:
            return [entry_to_item(e) for e in parse_feed(candidate)], candidate, "" if candidate == feed else "reservefeed gebruikt"
        except Exception as exc:  # opgegeven feed werkt niet: probeer reservefeed en daarna autodiscovery
            error = error or exc
    found = discover_feed(source["url"])
    if found and found != feed:
        return [entry_to_item(e) for e in parse_feed(found)], found, "feed automatisch gevonden"
    raise ValueError(f"geen werkende feed ({error})" if error else "website kondigt geen feed aan")


def collect(sources, lookback_hours, budget=None, skip=None):
    """Haalt alle actieve bronnen op; een fout bij één bron stopt de rest niet. Per bron wordt vastgelegd wat er gevonden en
    waarom iets is weggelaten (zonder datum, te oud, filter, ongeldige link), zodat stille bronnen zichtbaar zijn."""
    import os, time
    budget = float(os.environ.get("COLLECT_BUDGET", 900)) if budget is None else budget  # seconden voor alle bronnen samen
    begin = time.monotonic()
    items, status = [], []
    for s in sources:
        row = {"id": s["id"], "name": s["name"], "checked": iso(now())}
        if skip and s["id"] in skip and s.get("enabled", True):
            status.append({**row, "state": "overgeslagen", "note": skip[s["id"]]})
            continue
        if s.get("enabled", True) and s["type"] not in ("manual", "search") and time.monotonic() - begin > budget:
            status.append({**row, "state": "overgeslagen", "note": f"tijdbudget van {int(budget)} s voor het verzamelen is op; bron overgeslagen"})
            continue
        if not s.get("enabled", True):
            status.append({**row, "state": "uit"})
            continue
        if s["type"] in ("manual", "search"):
            status.append({**row, "state": "handmatig" if s["type"] == "manual" else "zoekactie",
                           "note": s.get("note", "")})
            continue
        started = time.monotonic()
        try:
            found, feed, note = fetch_source(s)
        except Exception as exc:
            status.append({**row, "state": "fout", "note": str(exc)[:200], "seconds": round(time.monotonic() - started, 1)})
            continue
        cutoff = now() - timedelta(hours=max(lookback_hours, s.get("maxAgeDays", 0) * 24))
        n = {"found": len(found), "noDate": 0, "tooOld": 0, "badItem": 0, "filtered": 0, "review": 0, "kept": 0}
        newest = None
        for it in found:
            when = parse_iso(it["published"])
            if when and (not newest or when > newest) and when <= now() + timedelta(days=1):
                newest = when
            if not it["url"].startswith(("http://", "https://")) or not it["title"]:
                n["badItem"] += 1
                continue
            if not when or when > now() + timedelta(days=1):
                n["noDate"] += 1  # zonder betrouwbare datum niet opnemen
                continue
            if when < cutoff:
                n["tooOld"] += 1
                continue
            if s.get("filter") and not SECURITY_RX.search(it["title"] + " " + it["text"][:600]):
                if REVIEW_RX.search(it["title"] + " " + it["text"][:600]):  # geen harde treffer, wel een zwak signaal
                    n["review"] += 1
                    REVIEW.append({"title": it["title"], "url": it["url"], "published": it["published"], "source": s["name"], "sourceId": s["id"], "region": s.get("region", "INT")})
                else:
                    n["filtered"] += 1
                continue
            it["source"] = s
            it["cves"] = sorted({c.upper() for c in CVE_RX.findall(it["title"] + " " + it["text"])})
            items.append(it)
            n["kept"] += 1
        status.append({**row, "state": "ok", "lastSuccess": row["checked"], "items": n["kept"], "feed": feed, "note": note,
                       "counts": n, "newestItem": iso(newest) if newest else None, "seconds": round(time.monotonic() - started, 1)})
    return items, status


def page_text(url, limit=12000):
    """Lees de oorspronkelijke publicatie, alleen als robots.txt dat toestaat."""
    try:
        if not allowed(url):
            return ""
        r = get(url)
        if "html" not in r.headers.get("content-type", ""):
            return ""
        m = re.search(r"(?is)<(article|main)\b.*?</\1>", r.text)
        return clean(m.group(0) if m else r.text)[:limit]
    except requests.RequestException:
        return ""


RETRY_STATUS = {429, 500, 502, 503, 504}


def get_retry(url, tries=3, wait=(5, 15), timeout=25):
    """Haalt een URL op en herhaalt alleen bij tijdelijke fouten (time-out, verbindingsfout, 429 en 5xx), met oplopende
    wachttijd en respect voor Retry-After. Een 403 of 404 wordt nooit herhaald of omzeild."""
    import time
    for n in range(tries):
        try:
            return get(url, timeout=timeout)
        except (requests.Timeout, requests.ConnectionError) as exc:
            err, delay = exc, wait[min(n, len(wait) - 1)]
        except requests.HTTPError as exc:
            code = getattr(exc.response, "status_code", None)
            if code not in RETRY_STATUS:
                raise
            retry_after = (getattr(exc.response, "headers", None) or {}).get("Retry-After", "")
            err, delay = exc, min(int(retry_after), 60) if str(retry_after).isdigit() else wait[min(n, len(wait) - 1)]
        if n == tries - 1:
            raise err
        time.sleep(delay)


class Nvd:
    """Eén NVD-client per run: geen dubbele aanvragen, vaste pauze (zonder sleutel geldt een strikte limiet), een
    aanvraagbudget en een stop na drie opeenvolgende fouten. Een fout of lege respons laat bestaande gegevens ongemoeid
    en laat de pipeline nooit mislukken."""
    PAUSE, STOP_AFTER = 6.5, 3

    def __init__(self, budget=35):
        self.budget, self.used, self.cache, self.failures, self.stopped, self.errors = budget, 0, {}, 0, False, []

    def lookup(self, cve):
        """Geeft (status, data): 'ok' met {'cvss','vector'}, 'leeg' (NVD kent nog geen score), 'fout' of 'overgeslagen'."""
        import time
        if cve in self.cache:
            return self.cache[cve]
        if self.stopped or self.used >= self.budget:
            return "overgeslagen", None
        self.used += 1
        try:
            data = get_retry("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve).json()
            vulns = data.get("vulnerabilities") or []
            metrics = vulns[0]["cve"].get("metrics", {}) if vulns else {}
            result = ("leeg", None)
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if metrics.get(key):
                    cd = metrics[key][0]["cvssData"]
                    result = ("ok", {"cvss": cd["baseScore"], "vector": cd.get("vectorString")})
                    break
            self.failures = 0
        except Exception as exc:  # netwerk, limiet, onverwachte vorm: noteren en doorgaan
            self.failures += 1
            self.errors.append(f"NVD {cve}: {type(exc).__name__}: {exc}"[:200])
            code = getattr(getattr(exc, "response", None), "status_code", None)
            if self.failures >= self.STOP_AFTER or code == 403:
                self.stopped = True
                self.errors.append("NVD: verversing voor de rest van deze run gestopt")
            return "fout", None  # niet in de cache: een volgende run mag het opnieuw proberen
        self.cache[cve] = result
        time.sleep(self.PAUSE)
        return result


def _cve_order(items):
    """Volgorde voor CVE's zonder CVSS: eerst misbruik (KEV, gemeld), dan hoge EPSS, dan nieuwste."""
    return sorted(items, key=lambda i: (not i.get("kev"), not i.get("exploited"), -(i.get("epss") or 0), _neg(i.get("published")), i["cve"]))


def _neg(text):
    return tuple(-ord(c) for c in (text or ""))


def fetch_epss(cves):
    """EPSS in groepen van 80. Geeft ({cve: kans}, fouten); bij een fout of lege respons blijven bestaande waarden staan."""
    scores, errors = {}, []
    for n in range(0, len(cves), 80):
        try:
            data = get_retry("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[n:n + 80]), tries=2).json()
            scores.update({d["cve"].upper(): float(d["epss"]) for d in data.get("data") or []})
        except Exception as exc:
            errors.append(f"EPSS: {type(exc).__name__}: {exc}"[:200])
    return scores, errors


def enrich_cves(articles, nvd=None, limit=25):
    """CVSS (NVD) en EPSS (FIRST): ernst en kans op misbruik, apart van elkaar. Alleen CVE's zonder score worden aan NVD gevraagd."""
    wanted = sorted({c.upper() for a in articles for c in a.get("cves", [])[:3]})
    if not wanted:
        return []
    nvd = nvd or Nvd()
    epss, errors = fetch_epss(wanted)
    have = {c for a in articles if a.get("severity", {}).get("cvss") is not None for c in a.get("cves", [])[:1]}
    need = [c for c in wanted if c not in have]
    start, cvss, vectors = nvd.used, {}, {}
    for cve in need:
        if nvd.used - start >= limit:
            break
        status, data = nvd.lookup(cve)
        if status == "ok":
            cvss[cve], vectors[cve] = data["cvss"], data["vector"]
    errors += nvd.errors
    nvd.errors = []
    for a in articles:
        scores = [cvss[c] for c in a.get("cves", []) if c in cvss]
        probs = [epss[c] for c in a.get("cves", []) if c in epss]
        if scores:
            a["severity"] = {"cvss": max(scores), "source": "NVD"}
            best = next(c for c in a.get("cves", []) if cvss.get(c) == max(scores))
            if vectors.get(best):
                a["severity"]["vector"] = vectors[best]
        if probs:
            a.setdefault("likelihood", {})["epss"] = max(probs)
    return errors


def refresh_items(items, nvd_limit=10, nvd=None, recheck_days=1):
    """Ververst EPSS voor alle bundelitems en haalt CVSS (score en vector) op voor een beperkt aantal items die dat missen,
    in volgorde van belang. Items waarvoor NVD de afgelopen 24 uur een lege respons gaf (nog niet beoordeeld) worden niet opnieuw gevraagd. Ontbrekende
    gegevens blijven leeg; er wordt niets geschat of overschreven met lege waarden."""
    nvd = nvd or Nvd()
    scores, errors = fetch_epss(sorted({i["cve"] for i in items}))
    for i in items:
        if i["cve"] in scores:
            i["epss"] = scores[i["cve"]]
    cutoff = iso(now() - timedelta(days=recheck_days))
    todo = [i for i in _cve_order(items) if i.get("cvss") is None and (i.get("nvdChecked") or "") < cutoff]
    start = nvd.used
    for i in todo:
        if nvd.used - start >= nvd_limit or nvd.stopped:
            break
        status, data = nvd.lookup(i["cve"])
        if status == "ok":
            i["cvss"], i["cvssVector"] = data["cvss"], data["vector"]
        if status in ("ok", "leeg"):
            i["nvdChecked"] = iso(now())
    errors += nvd.errors
    nvd.errors = []
    return errors
