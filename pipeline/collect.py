"""Stap 1-3: bronnen controleren, publicaties ophalen, datum controleren."""
import calendar, html, re
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import feedparser
import requests

from common import CVE_RX, SECURITY_RX, USER_AGENT, iso, now, parse_iso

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


def entry_to_item(e):
    t = e.get("published_parsed") or e.get("updated_parsed")
    published = iso(datetime.fromtimestamp(calendar.timegm(t), timezone.utc)) if t else None
    body = e.get("content", [{}])[0].get("value") or e.get("summary", "")
    return {"title": clean(e.get("title", "")), "url": e.get("link", ""), "published": published, "text": clean(body)[:6000]}


def fetch_kev(source):
    items = []
    for v in get(source["feed"]).json()["vulnerabilities"]:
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
    if feed:
        try:
            return [entry_to_item(e) for e in parse_feed(feed)], feed, ""
        except Exception as exc:  # opgegeven feed werkt niet: probeer autodiscovery
            error = exc
    found = discover_feed(source["url"])
    if found and found != feed:
        return [entry_to_item(e) for e in parse_feed(found)], found, "feed automatisch gevonden"
    raise ValueError(f"geen werkende feed ({error})" if error else "website kondigt geen feed aan")


def collect(sources, lookback_hours):
    """Haalt alle actieve bronnen op; een fout bij één bron stopt de rest niet."""
    items, status = [], []
    for s in sources:
        row = {"id": s["id"], "name": s["name"], "checked": iso(now())}
        if not s.get("enabled", True):
            status.append({**row, "state": "uit"})
            continue
        if s["type"] in ("manual", "search"):
            status.append({**row, "state": "handmatig" if s["type"] == "manual" else "zoekactie",
                           "note": s.get("note", "")})
            continue
        try:
            found, feed, note = fetch_source(s)
        except Exception as exc:
            status.append({**row, "state": "fout", "note": str(exc)[:200]})
            continue
        cutoff = now() - timedelta(hours=max(lookback_hours, s.get("maxAgeDays", 0) * 24))
        kept = 0
        for it in found:
            when = parse_iso(it["published"])
            if not it["url"].startswith(("http://", "https://")) or not it["title"]:
                continue
            if not when or when < cutoff or when > now() + timedelta(days=1):
                continue  # zonder betrouwbare datum niet opnemen
            if s.get("filter") and not SECURITY_RX.search(it["title"] + " " + it["text"][:600]):
                continue
            it["source"] = s
            it["cves"] = sorted({c.upper() for c in CVE_RX.findall(it["title"] + " " + it["text"])})
            items.append(it)
            kept += 1
        status.append({**row, "state": "ok", "lastSuccess": row["checked"], "items": kept, "feed": feed, "note": note})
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


def enrich_cves(articles):
    """CVSS (NVD) en EPSS (FIRST): ernst en kans op misbruik, apart van elkaar."""
    wanted = sorted({c for a in articles for c in a.get("cves", [])[:3]})
    if not wanted:
        return []
    errors, epss, cvss = [], {}, {}
    try:
        for i in range(0, len(wanted), 80):
            data = get("https://api.first.org/data/v1/epss?cve=" + ",".join(wanted[i:i + 80])).json()
            epss.update({d["cve"]: float(d["epss"]) for d in data.get("data", [])})
    except Exception as exc:
        errors.append(f"EPSS: {exc}")
    import time
    for cve in wanted[:25]:  # NVD beperkt aanvragen zonder sleutel
        try:
            data = get("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve).json()
            metrics = data["vulnerabilities"][0]["cve"]["metrics"] if data["vulnerabilities"] else {}
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if metrics.get(key):
                    cvss[cve] = metrics[key][0]["cvssData"]["baseScore"]
                    break
            time.sleep(6.5)
        except Exception as exc:
            errors.append(f"NVD {cve}: {exc}")
            break
    for a in articles:
        scores = [cvss[c] for c in a.get("cves", []) if c in cvss]
        probs = [epss[c] for c in a.get("cves", []) if c in epss]
        if scores:
            a["severity"] = {"cvss": max(scores), "source": "NVD"}
        if probs:
            a.setdefault("likelihood", {})["epss"] = max(probs)
    return errors
