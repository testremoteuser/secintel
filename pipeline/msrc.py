"""De Microsoft Security Update Guide bundelen per dag en productgroep, met dynamische herbeoordeling.

Model
- Elke MSRC-kwetsbaarheid is een *item* met alle beschikbare gegevens (CVE, CVSS en vector, EPSS, KEV, prioriteit,
  relevantie, producten, KB-nummers, officiële URL, datum). Ontbrekende gegevens blijven leeg (None of lege lijst).
- Een item is los (eigen bericht) of gebundeld (alleen in een bundelbericht, maximaal `maxPerBundle` per bundel).
- Bij elke run wordt elk gebundeld item opnieuw beoordeeld. Komt er KEV, actief misbruik, kritieke prioriteit, een
  hoge score of een nieuw nieuwsbericht bij, dan wordt het item alsnog een los bericht, tenzij er al een los bericht
  over die CVE bestaat (dan wordt alleen gekoppeld, zodat niets dubbel verschijnt).
- Bundelberichten hebben `kind: "bundel"` en `bundle: {day, group, part, parts, patchTuesday, items}`.
"""
import copy, hashlib, re
from collections import defaultdict
from datetime import date, timedelta

from common import AMS, CVE_RX, EXPLOITED_RX, ROOT, assess, canonical_url, iso, load, now, parse_iso

CONFIG_PATH = ROOT / "pipeline" / "msrc_filter.json"
MONTHS = ["januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december"]
VULN_TYPE = re.compile(r"\s+(?:Remote Code Execution|Elevation of Privilege|Information Disclosure|Denial of Service|Security Feature Bypass|Spoofing|Tampering|Cross-?site Scripting)\b.*$", re.I)
KB_RX = re.compile(r"\bKB\d{6,8}\b", re.I)
SOURCE = {"name": "Microsoft Security Update Guide", "type": "leverancier", "reliability": 4, "primary": True}

DEFAULTS = {
    "enabled": True, "urlPrefix": "https://msrc.microsoft.com/update-guide/vulnerability/", "maxPerBundle": 30,
    "refreshDays": 30, "nvdPerRun": 10,
    "standalone": {"exploited": True, "priorities": ["Kritiek", "Hoog"], "minCvss": 9.0, "minEpss": 0.1,
                   "products": [], "alwaysBundle": ["Chromium"], "cves": []},
    "families": [], "fallbackFamily": "Overige Microsoft-producten",
}


def load_config(path=CONFIG_PATH):
    cfg = copy.deepcopy(DEFAULTS)
    user = load(path, {})
    standalone = {**cfg["standalone"], **user.get("standalone", {})}
    cfg.update({k: v for k, v in user.items() if k != "standalone"})
    cfg["standalone"] = standalone
    return cfg


def cve_of(url):
    m = CVE_RX.search(url or "")
    return m.group(0).upper() if m else None


def is_msrc(article, cfg):
    """Een los, nog niet samengevoegd MSRC-bericht (geen bundel, geen handgeschreven analyse)."""
    s = article.get("sources", [])
    return (article.get("kind") != "bundel" and article.get("analysisType") == "automatisch" and len(s) == 1
            and s[0]["url"].startswith(cfg["urlPrefix"]) and cve_of(s[0]["url"]) is not None)


# ---------- items ----------
def _any(words, text):
    return any(re.search(r"(?<![A-Za-z0-9])" + re.escape(w), text, re.I) for w in words)


def family(title, cfg):
    for pattern, name in cfg.get("families", []):
        if re.search(pattern, title, re.I):
            return name
    return cfg["fallbackFamily"]


def product_title(title):
    """'CVE-2026-1 Windows Kernel Elevation of Privilege Vulnerability' wordt 'Windows Kernel'."""
    t = re.sub(r"^(?:CVE-\d{4}-\d+)\s+", "", title)
    return VULN_TYPE.sub("", t) if t != title else title


def products_of(title):
    """Producten zoals de titel ze noemt. Onbekend blijft een lege lijst."""
    if re.match(r"^Chromium\b", title):
        return ["Chromium"]
    if not re.match(r"^CVE-\d{4}-\d+\s", title):
        return []
    p = product_title(title).strip()
    return [p] if p and len(p) <= 60 else []


def assess_item(item):
    """Prioriteit en relevantie met dezelfde regels als voor losse artikelen (common.assess). De vier beoordelingsassen blijven
    gescheiden vastgelegd: technische ernst (CVSS), misbruikstatus (CISA KEV, gemeld misbruik), misbruikwaarschijnlijkheid (EPSS)
    en organisatorische relevantie. EPSS en CVSS-vector beïnvloeden de prioriteit niet; alleen KEV, gemeld misbruik, een
    CVSS van 9 of hoger bij veelgebruikte software en de bestaande onderwerpregels doen dat."""
    kev, reported = bool(item.get("kev")), bool(item.get("exploited"))
    pseudo = {"categories": ["kwetsbaarheden", "microsoft"], "region": "INT", "likelihood": {"kev": kev},
              "severity": {"cvss": item["cvss"]} if item.get("cvss") is not None else {}}
    # gemeld misbruik (bron of tekst) telt als misbruik, ook zonder KEV; EPSS wordt hier bewust niet meegegeven
    assess(pseudo, f"{item['title']} {item['summary']}" + (" actively exploited" if reported else ""))
    item["priority"], item["priorityReason"] = pseudo["priority"], pseudo["priorityReason"]
    item["relevance"] = {"score": pseudo["relevance"]["score"], "reason": pseudo["relevance"]["reason"]}
    item["exploited"] = reported or bool(EXPLOITED_RX.search(f"{item['title']} {item['summary']}"))  # los van KEV
    item["assessment"] = describe(item)
    return item


def describe(item):
    """Vier aparte velden met elk een eigen motivatie. Ontbrekende gegevens worden als zodanig benoemd."""
    cvss, epss = item.get("cvss"), item.get("epss")
    if cvss is None:
        sev = "CVSS niet beschikbaar (NVD heeft nog geen score of is niet bevraagd)."
    else:
        level = "kritiek" if cvss >= 9 else "hoog" if cvss >= 7 else "middel" if cvss >= 4 else "laag"
        sev = f"CVSS {cvss} ({level})" + (f", vector {item['cvssVector']}." if item.get("cvssVector") else ", vector niet beschikbaar.")
    if item.get("kev"):
        exp = "Staat in de CISA KEV-lijst (bevestigd misbruik)."
    elif item.get("exploited"):
        exp = "Misbruik gemeld in de bron of berichtgeving; niet in CISA KEV."
    else:
        exp = "Geen misbruik gemeld en niet in CISA KEV."
    if epss is None:
        lik = "EPSS niet beschikbaar."
    else:
        lik = f"EPSS {epss * 100:.1f}% kans op misbruik binnen 30 dagen" + (" (hoog, >= 10%)." if epss >= 0.1 else ".")
    return {"severity": sev, "exploitation": exp, "likelihood": lik, "relevance": item.get("relevance", {}).get("reason", ""),
            "priority": item.get("priorityReason", "")}


def make_item(article, cfg, kev_ids=()):
    src = article["sources"][0]
    cve = cve_of(src["url"])
    sev, like = article.get("severity", {}), article.get("likelihood", {})
    text = f"{article['title']} {article['summary']}"
    item = {"cve": cve, "title": article["title"], "group": family(article["title"], cfg), "products": products_of(article["title"]),
            "kb": sorted({k.upper() for k in KB_RX.findall(text)}), "summary": article["summary"][:400], "url": src["url"],
            "published": article["published"], "cvss": sev.get("cvss"), "cvssVector": sev.get("vector"), "epss": like.get("epss"),
            "kev": bool(like.get("kev") or cve in kev_ids), "exploited": bool(like.get("exploitedReported") and not like.get("kev")),
            "articleId": None, "legacyId": article["id"], "standalone": None}
    return assess_item(item)


def upgrade_item(item, cfg, kev_ids=()):
    """Vult velden aan bij items uit een oudere bundelversie. Niets wordt geschat: onbekend blijft leeg."""
    item.setdefault("products", products_of(item["title"]))
    item.setdefault("kb", sorted({k.upper() for k in KB_RX.findall(f"{item['title']} {item['summary']}")}))
    for k in ("cvss", "cvssVector", "epss", "articleId", "standalone", "nvdChecked"):
        item.setdefault(k, None)
    item.setdefault("kev", False)
    item["kev"] = bool(item["kev"] or item["cve"] in kev_ids)
    item["group"] = family(item["title"], cfg)
    return assess_item(item)


def standalone_check(item, cfg):
    """(as, reden) waarom dit item een los bericht hoort te zijn, of None. De as laat zien welk criterium de doorslag gaf:
    misbruik, prioriteit, ernst (CVSS), waarschijnlijkheid (EPSS), relevantie (kernproduct) of handmatig. Alleen
    misbruik en prioriteit bepalen de prioriteit van het losse bericht; de overige assen maken het zichtbaar, niet Kritiek."""
    c = cfg["standalone"]
    if item["cve"] in [x.upper() for x in c.get("cves", [])]:
        return "handmatig", "handmatig ingesteld"
    if c.get("exploited") and item.get("kev"):
        return "misbruik", "staat in CISA KEV (actief misbruik)"
    if c.get("exploited") and item.get("exploited"):
        return "misbruik", "actief misbruik gemeld"
    if item.get("priority") in c.get("priorities", []):
        return "prioriteit", f"prioriteit {item['priority']}"
    if c.get("minCvss") is not None and (item.get("cvss") or 0) >= c["minCvss"]:
        return "ernst", f"CVSS {item['cvss']}"
    if c.get("minEpss") is not None and (item.get("epss") or 0) >= c["minEpss"]:
        return "waarschijnlijkheid", f"hoge kans op misbruik (EPSS {item['epss'] * 100:.1f}%), prioriteit blijft {item['priority']}"
    if _any(c.get("alwaysBundle", []), item["title"]):
        return None
    if _any(c.get("products", []), item["title"]):
        return "relevantie", "kernproduct"
    return None


def standalone_reason(item, cfg):
    got = standalone_check(item, cfg)
    return got[1] if got else None


def day_of(published):
    return parse_iso(published).astimezone(AMS).date()


def is_patch_tuesday(d):
    return d.weekday() == 1 and 8 <= d.day <= 14


def bundle_id(day, group, part):
    return hashlib.sha1(f"secintel-msrc-bundel:{day}:{group}:{part}".encode()).hexdigest()[:12]


def item_article(item, stamp, reason):
    """Maakt van een gebundeld item een los bericht. Het oorspronkelijke artikel-id blijft behouden (oude links werken)."""
    art = {"id": item["legacyId"], "title": item["title"], "summary": item["summary"], "categories": ["kwetsbaarheden", "microsoft"],
           "region": "INT", "published": item["published"], "updated": stamp, "firstSeen": stamp, "eventDate": "",
           "sources": [{**SOURCE, "url": item["url"], "title": item["title"], "published": item["published"]}], "cves": [item["cve"]],
           "severity": {k: v for k, v in (("cvss", item.get("cvss")), ("source", "NVD" if item.get("cvss") is not None else None),
                                           ("vector", item.get("cvssVector"))) if v is not None},
           "likelihood": {"kev": bool(item.get("kev")), **({"epss": item["epss"]} if item.get("epss") is not None else {})},
           "legalStatus": "", "analysis": None, "analysisType": "automatisch",
           "updates": [{"date": stamp, "note": f"Eerder gebundeld, nu los bericht: {reason}. Ernst: {describe(item)['severity']} Misbruik: {describe(item)['exploitation']} Kans: {describe(item)['likelihood']}"}]}
    assess(art, f"{item['title']} {item['summary']}")
    return art


# ---------- koppelen en herbeoordelen ----------
def _items(articles):
    return [i for a in articles if a.get("kind") == "bundel" for i in a["bundle"]["items"]]


def link(articles):
    """Koppelt items aan losse berichten over dezelfde CVE (nieuws, CISA KEV) en voegt de officiële MSRC-bron toe aan dat
    bericht. Zo ontstaat geen dubbele berichtgeving. Handgeschreven artikelen worden nooit gewijzigd."""
    index = {i["cve"]: i for i in _items(articles)}
    linked = 0
    for a in articles:
        if a.get("kind") == "bundel" or len(a.get("cves", [])) > 3:
            continue  # bundels en overzichtsartikelen met veel CVE's tellen niet als bericht over één CVE
        for cve in a.get("cves", []):
            item = index.get(cve)
            if not item:
                continue
            if not item.get("articleId"):
                item["articleId"] = a["id"]
                linked += 1
            like = a.get("likelihood", {})
            item["kev"] = bool(item.get("kev") or like.get("kev"))
            item["exploited"] = bool(item.get("exploited") or (like.get("exploitedReported") and not like.get("kev")))
            if a.get("analysisType") != "handmatig" and not any(canonical_url(s["url"]) == canonical_url(item["url"]) for s in a["sources"]):
                a["sources"].append({**SOURCE, "url": item["url"], "title": item["title"], "published": item["published"]})
    return linked


def open_items(articles, cfg):
    """Gebundelde items die elke run ververst worden: recent en nog zonder los bericht."""
    cutoff = iso(now() - timedelta(days=cfg.get("refreshDays", 30)))
    return [i for i in _items(articles) if not i.get("articleId") and i["published"] >= cutoff]


# ---------- bundelartikelen ----------
def build_bundle(day, group, part, parts, items, old, stamp):
    items = sorted(items, key=lambda i: i["cve"])
    day_txt = f"{day.day} {MONTHS[day.month - 1]} {day.year}"
    bundled = [i for i in items if not i["standalone"]]
    loose = len(items) - len(bundled)
    pt = is_patch_tuesday(day)
    name = f"Microsoft Patch Tuesday {day_txt}" if pt else f"Microsoft Security Update Guide {day_txt}"
    where = f"{group}, deel {part} van {parts}" if parts > 1 else group
    ranks = {p: sum(i["priority"] == p for i in bundled) for p in ("Kritiek", "Hoog", "Gemiddeld", "Laag")}
    cvss = [i["cvss"] for i in items if i.get("cvss") is not None]
    top = ", ".join(f"{n}x {p}" for p, n in ranks.items() if n)
    return {
        "id": bundle_id(day, group, part), "kind": "bundel",
        "title": f"{name}: {where} ({len(items)} {'kwetsbaarheid' if len(items) == 1 else 'kwetsbaarheden'})",
        "summary": (f"Dit is een bundel, geen los incident. Op {day_txt}{' (Patch Tuesday)' if pt else ''} publiceerde Microsoft kwetsbaarheden "
                    f"in de categorie {group}. Deze bundel bevat er {len(items)}: {len(bundled)} alleen hier ({top or 'geen'}) "
                    + (f"en {loose} die als los bericht zijn gepubliceerd omdat ze actief worden misbruikt, ernstig zijn of een kernproduct raken. " if loose else ". ")
                    + "Elke kwetsbaarheid wordt opnieuw beoordeeld en kan later alsnog een los bericht worden. Zoek of filter de lijst op CVE, product of prioriteit."),
        "categories": ["kwetsbaarheden", "microsoft"], "region": "INT",
        "published": min(i["published"] for i in items), "updated": max(i["published"] for i in items),
        "firstSeen": (old or {}).get("firstSeen", stamp), "eventDate": day.isoformat(),
        "sources": [{**SOURCE, "url": "https://msrc.microsoft.com/update-guide", "title": "Microsoft Security Update Guide",
                     "published": min(i["published"] for i in items)}],
        "cves": [i["cve"] for i in items], "severity": {"cvss": max(cvss), "source": "NVD"} if cvss else {},
        "likelihood": {"kev": False, "exploitedReported": any(i["exploited"] for i in items)},
        "legalStatus": "", "analysis": None, "analysisType": "automatisch", "updates": (old or {}).get("updates", []),
        "priority": "Gemiddeld",
        "priorityReason": "Bundel van kwetsbaarheden zonder actief misbruik of kritieke ernst; die staan los. (automatische regel)",
        "actionRequired": False,
        "relevance": {"score": 2, "reason": "Geraakt: Microsoft-ecosysteem (bundel).", "microsoft": True, "nl": False, "eu": False, "government": False},
        "bundle": {"day": day.isoformat(), "group": group, "part": part, "parts": parts, "patchTuesday": pt, "items": items},
    }


def rebuild(articles, items, cfg, stamp):
    """Verdeelt alle items over bundels (dag, productgroep, maximaal `maxPerBundle`). Bestaande bundels houden hun items."""
    limit = cfg.get("maxPerBundle", 30)
    old = {a["id"]: a for a in articles if a.get("kind") == "bundel"}
    spot = {i["cve"]: b["id"] for b in old.values() if "part" in b["bundle"] for i in b["bundle"]["items"]}
    groups = defaultdict(list)
    for i in items:
        groups[(day_of(i["published"]).isoformat(), i["group"])].append(i)
    built = {}
    for (day, group), members in groups.items():
        parts = {b["bundle"]["part"]: [] for b in old.values() if b["bundle"].get("day") == day and b["bundle"].get("group") == group and "part" in b["bundle"]}
        part_of = {b["id"]: b["bundle"]["part"] for b in old.values() if b["bundle"].get("day") == day and b["bundle"].get("group") == group and "part" in b["bundle"]}
        if not parts and all(i["standalone"] for i in members):
            continue  # alleen losse berichten: geen bundel nodig
        todo = []
        for i in sorted(members, key=lambda x: x["cve"]):
            p = part_of.get(spot.get(i["cve"]))
            (parts[p] if p is not None else todo).append(i)
        for i in todo:
            slot = next((p for p in sorted(parts) if len(parts[p]) < limit), None)
            if slot is None:
                slot = max(parts, default=0) + 1
                parts[slot] = []
            parts[slot].append(i)
        used = sorted(p for p in parts if parts[p])
        for rank, p in enumerate(used, 1):
            art = build_bundle(date.fromisoformat(day), group, p, len(used), parts[p], old.get(bundle_id(day, group, p)), stamp)
            built[art["id"]] = art
    articles[:] = [a for a in articles if a.get("kind") != "bundel"] + list(built.values())
    return built


def bundle(articles, cfg, stamp=None, kev_ids=None):
    """Bundelt, herbeoordeelt en publiceert zo nodig opnieuw individueel. Herhaalde uitvoering geeft hetzelfde resultaat."""
    stats = {"bundled": 0, "standalone": 0, "promoted": 0, "bundles": 0, "cves": 0}
    if not cfg.get("enabled", True):
        return stats
    stamp = stamp or iso(now())
    kev_ids = {k.upper() for k in (kev_ids or ())}
    pool = {}
    for i in _items(articles):  # items uit eerdere runs, ook uit oudere bundelversies
        pool[i["cve"]] = upgrade_item(i, cfg, kev_ids)
    removed = set()
    for a in list(articles):  # nieuwe losse MSRC-berichten
        if not is_msrc(a, cfg):
            continue
        item = make_item(a, cfg, kev_ids)
        prev = pool.get(item["cve"], {})
        # Eenmaal los gepubliceerd door herbeoordeling blijft los; zo verdwijnt een bericht nooit stilletjes weer.
        item["standalone"] = standalone_reason(item, cfg) or (prev.get("standalone") if prev.get("promoted") else None)
        if item["standalone"]:
            item["articleId"] = a["id"]
            stats["standalone"] += 1
        else:
            removed.add(a["id"])
            stats["bundled"] += 1
        pool[item["cve"]] = {**prev, **{k: v for k, v in item.items() if v is not None or k not in prev}}
    articles[:] = [a for a in articles if a["id"] not in removed]
    rebuild(articles, list(pool.values()), cfg, stamp)  # bundelartikelen bevatten nu de gezamenlijke items
    stats["linked"] = link(articles)  # bestaande losse berichten over dezelfde CVE gaan voor: geen dubbele publicatie
    existing_ids = {a["id"] for a in articles}
    index = {i["cve"]: i for i in _items(articles)}
    for item in index.values():
        if item.get("articleId") or item["standalone"]:
            continue
        got = standalone_check(assess_item(item), cfg)
        if not got:
            continue
        axis, reason = got
        item["standaloneAxis"] = axis
        if item["legacyId"] in existing_ids:  # al individueel gepubliceerd onder het oude id
            item["articleId"], item["standalone"] = item["legacyId"], reason
            continue
        articles.append(item_article(item, stamp, reason))
        existing_ids.add(item["legacyId"])
        item["articleId"], item["standalone"], item["promoted"] = item["legacyId"], reason, True
        stats["promoted"] += 1
    rebuild(articles, list(index.values()), cfg, stamp)
    link(articles)
    items = _items(articles)
    stats["bundles"] = sum(a.get("kind") == "bundel" for a in articles)
    stats["cves"] = len(items)
    return stats


def known_urls(articles):
    return {canonical_url(i["url"]) for a in articles if a.get("kind") == "bundel" for i in a["bundle"]["items"]}


def drop_known(items, articles):
    """Verwijder verse feeditems die al in een bundel zitten, zodat ze niet opnieuw als los bericht ontstaan."""
    known = known_urls(articles)
    return [i for i in items if canonical_url(i["url"]) not in known]
