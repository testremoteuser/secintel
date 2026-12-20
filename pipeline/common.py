"""Gedeelde functies: tijd, opslag, categorisering, scores en deduplicatie."""
import hashlib, json, re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "site" / "data"
AMS = ZoneInfo("Europe/Amsterdam")
RECENT_DAYS = 90  # ouder gaat naar een jaararchief
USER_AGENT = "SecIntelDashboard/1.0 (persoonlijke nieuwsaggregator)"


def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def dump(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


def canonical_url(url):
    p = urlsplit(url.strip())
    q = [(k, v) for k, v in parse_qsl(p.query) if not k.lower().startswith(("utm_", "fbclid", "gclid"))]
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path.rstrip("/") or "/", urlencode(q), ""))


def article_id(url):
    return hashlib.sha1(canonical_url(url).encode()).hexdigest()[:12]


# ---------- categorisering ----------
def rx(*words):
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(words) + r")", re.I)


CATEGORY_RULES = {
    "wet-nl": rx(r"cyberbeveiligingswet", r"cbw\b", r"uavg", r"bio2?\b", r"autoriteit persoonsgegevens",
                 r"wetsvoorstel", r"tweede kamer", r"eerste kamer", r"staatsblad", r"rijksoverheid.{0,40}richtlijn"),
    "wet-eu": rx(r"nis ?2", r"gdpr", r"avg\b", r"dora\b", r"cyber resilience act", r"cra\b", r"ai act", r"ai-verordening",
                 r"eidas", r"edpb", r"european commission", r"europese commissie", r"regulation \(eu\)", r"certification scheme"),
    "aanvallen": rx(r"ransomware", r"phish", r"social engineering", r"supply.chain", r"malware", r"botnet", r"ddos",
                    r"hack(?:ed|er|ers)?\b", r"cyber ?attack", r"cyberaanval", r"breach", r"compromis", r"backdoor",
                    r"infostealer", r"threat actor", r"aanvallers", r"oauth"),
    "datalekken": rx(r"data ?breach", r"datalek", r"data (?:leak|theft|exposed)", r"gegevens (?:gestolen|gelekt|buitgemaakt)", r"stolen data", r"records exposed"),
    "kwetsbaarheden": rx(r"cve-\d{4}-\d+", r"vulnerabilit", r"kwetsbaarhe", r"zero.?day", r"exploit", r"patch tuesday", r"security (?:update|advisory)", r"beveiligingslek", r"rce\b"),
    "microsoft": rx(r"microsoft", r"windows", r"azure", r"entra", r"defender", r"purview", r"intune", r"sentinel", r"exchange (?:server|online)", r"sharepoint", r"office 365", r"m365", r"copilot", r"active directory"),
    "entra": rx(r"entra", r"azure ad\b", r"conditional access", r"privileged identity", r"identity protection"),
    "defender": rx(r"defender"),
    "purview": rx(r"purview", r"sensitivity label", r"data loss prevention", r"insider risk", r"retention polic"),
    "azure": rx(r"azure"),
    "overheid": rx(r"gemeente", r"overheid", r"rijksoverheid", r"provincie", r"waterschap", r"ministerie", r"government", r"municipal", r"public sector", r"publieke sector", r"vng\b", r"ibd\b"),
    "technieken": rx(r"zero trust", r"passkey", r"passwordless", r"phishing.resistant", r"threat hunting", r"xdr\b", r"posture management", r"privileged access", r"security automation", r"ai security", r"detection engineering", r"now generally available", r"public preview"),
}
NL_RX = rx(r"nederland", r"dutch", r"netherlands", r"amsterdam", r"rotterdam", r"den haag", r"gemeente", r"ncsc-nl")
EU_RX = rx(r"europe", r"european", r"europa", r"eu\b", r"enisa", r"cert-eu", r"europol")
IDENTITY_DATA_RX = rx(r"entra", r"conditional access", r"mfa\b", r"oauth", r"token", r"identity", r"active directory", r"purview", r"data loss", r"sentinel", r"intune", r"defender")
EXPLOITED_RX = rx(r"actively exploited", r"exploited in (?:the wild|attacks|zero)", r"under active (?:attack|exploitation)", r"actief misbruik", r"actief (?:wordt )?misbruikt", r"zero.?day.{0,30}exploit")
COMMON_PRODUCT_RX = rx(r"microsoft", r"windows", r"exchange", r"azure", r"entra", r"sharepoint", r"office", r"fortinet", r"fortigate", r"cisco", r"citrix", r"netscaler", r"ivanti", r"vmware", r"palo alto", r"chrome", r"apple", r"linux", r"sap\b")
SECURITY_RX = rx(r"secur", r"cyber", r"beveilig", r"privacy", r"hack", r"ransomware", r"phish", r"vulnerab", r"kwetsbaar", r"datalek", r"breach", r"malware", r"exploit", r"cve-\d",
                 r"gdpr", r"avg\b", r"persoonsgegevens", r"personal data", r"data protection", r"gegevensbescherming", r"nis ?2", r"ddos", r"supply.chain",
                 r"zero.?day", r"botnet", r"spyware", r"identiteitsfraude", r"online fraud", r"encryptie", r"encryption", r"\bAI[- ](?:security|beveiliging)", r"prompt injection",
                 r"oauth", r"\bentra\b", r"conditional access", r"microsoft defender", r"defender for", r"purview", r"backdoor", r"inloggegevens", r"credential", r"infostealer", r"threat actor",
                 r"aanval(?:len)? op (?:de |een |het )?(?:ict|it-|systemen|netwerk|server|leverancier|software|cloud|dienstverlener)", r"cyberaanval", r"cyberincident", r"gehackt", r"gestolen gegevens", r"stolen data", r"identity theft", r"identiteitsdiefstal")
# Grensgevallen: geen harde treffer, maar mogelijk wel relevant. Deze komen niet als artikel binnen maar in review-queue.json.
REVIEW_RX = rx(r"storing", r"uitval", r"outage", r"offline", r"plat\b", r"boete", r"fine[sd]?\b", r"toezichthouder", r"regulator", r"wachtwoord", r"password", r"tweefactor", r"two-factor", r"\b2fa\b", r"\bmfa\b",
               r"authenticat", r"digid", r"misconfigur", r"bucket", r"lekt?\b", r"leak", r"jailbreak", r"\bllm\b", r"chatbot", r"algoritme", r"\bict\b", r"cloud", r"gegevens", r"patiënt", r"identity", r"identiteit")
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def classify(text, source):
    cats = [c for c, r in CATEGORY_RULES.items() if r.search(text)]
    topic = source.get("topic")
    if topic in CATEGORY_RULES and topic not in cats:
        cats.append(topic)
    if any(c in cats for c in ("entra", "defender", "purview", "azure")) and "microsoft" not in cats:
        cats.append("microsoft")
    return cats


def assess(article, text):
    """Regelgebaseerde scores. Ernst, kans op misbruik en relevantie blijven los van elkaar."""
    cats = article["categories"]
    region = article.get("region", "INT")
    kev = article.get("likelihood", {}).get("kev", False)
    cvss = article.get("severity", {}).get("cvss") or 0
    exploited = kev or bool(EXPLOITED_RX.search(text))
    common = bool(COMMON_PRODUCT_RX.search(text))

    if exploited and common:
        prio, why = "Kritiek", "Actief misbruik van veelgebruikte bedrijfssoftware."
    elif exploited:
        prio, why = "Hoog", "Er zijn aanwijzingen voor actief misbruik."
    elif cvss >= 9 and common:
        prio, why = "Hoog", f"CVSS {cvss} in veelgebruikte software; geen bevestigd misbruik gevonden."
    elif "datalekken" in cats or ("aanvallen" in cats and (region != "INT" or "overheid" in cats)):
        prio, why = "Hoog", "Aanval of datalek met mogelijke impact op Europese of publieke organisaties."
    elif cats and any(c in cats for c in ("kwetsbaarheden", "wet-nl", "wet-eu", "microsoft", "aanvallen")):
        prio, why = "Gemiddeld", "Relevant om te beoordelen of voor te bereiden."
    else:
        prio, why = "Laag", "Geen directe actie herkend."

    nl = bool(NL_RX.search(text)) or region == "NL"
    eu = nl or bool(EU_RX.search(text)) or region == "EU"
    gov = "overheid" in cats
    ms = "microsoft" in cats
    points, reasons = 1, []
    for cond, weight, label in ((ms, 2, "Microsoft-ecosysteem"), (bool(IDENTITY_DATA_RX.search(text)), 1, "identity, data of detectie"),
                                (nl, 1, "Nederland"), (not nl and eu, 0.5, "Europa"), (gov, 1, "overheid"), (exploited, 1, "actief misbruik")):
        if cond:
            points += weight
            reasons.append(label)
    score = max(1, min(5, int(points + 0.5)))

    action = prio == "Kritiek" or (prio == "Hoog" and score >= 4)
    article.update(priority=prio, priorityReason=why + " (automatische regel)", actionRequired=action,
                   relevance={"score": score, "reason": "Geraakt: " + (", ".join(reasons) or "geen kerngebied") + ".",
                              "microsoft": ms, "nl": nl, "eu": eu, "government": gov})
    article.setdefault("likelihood", {})["exploitedReported"] = exploited


# ---------- deduplicatie ----------
STOP = set("the a an of in on to for and or with from new de het een van op in voor en met uit bij is are has have after over via now als dat die naar microsoft security".split())


def tokens(title):
    return {w for w in re.findall(r"[a-z0-9\-]{3,}", title.lower()) if w not in STOP}


def similar(a_title, b_title):
    a, b = tokens(a_title), tokens(b_title)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def find_duplicate(item, articles):
    url = canonical_url(item["url"])
    when = parse_iso(item.get("published")) or now()
    cves = set(item.get("cves", []))
    for art in articles:
        if art.get("kind") != "bundel" and any(canonical_url(s["url"]) == url for s in art["sources"]):
            return art
    for art in articles:
        if art.get("kind") == "bundel":
            continue  # bundels zijn nooit de basis van een ontdubbeling
        other = parse_iso(art.get("updated") or art.get("published")) or now()
        if abs((when - other).days) > 7:
            continue
        acves = set(art.get("cves", []))
        # Verzamelberichten (veel CVE's) nooit op CVE samenvoegen.
        if cves and acves and len(cves) <= 3 and len(acves) <= 3 and cves & acves:
            return art
        if cves and acves and not cves & acves:
            continue
        if any(similar(item["title"], s["title"]) >= 0.5 for s in art["sources"]):
            return art
    return None


# ---------- opslag ----------
LIGHT_DROP = ("analysis", "updates")


def load_all():
    """Laad alle artikelen (recent + archief), met hun analyse."""
    items = []
    for f in [DATA / "index.json", *sorted(DATA.glob("archive-*.json"))]:
        items += load(f, {}).get("articles", [])
    for a in items:
        full = load(DATA / "articles" / f"{a['id']}.json", {})
        for k in LIGHT_DROP:
            a[k] = full.get(k) if full.get(k) is not None else ([] if k == "updates" else None)
        a.pop("bundleCount", None)
        if full.get("bundle"):
            a["bundle"] = full["bundle"]
    return items


def save_all(articles):
    articles.sort(key=lambda a: a.get("updated") or a.get("published") or "", reverse=True)
    cutoff = iso(now() - timedelta(days=RECENT_DAYS))
    recent, archive = [], {}
    for a in articles:
        dump(DATA / "articles" / f"{a['id']}.json", a)
        light = {k: v for k, v in a.items() if k not in LIGHT_DROP and k != "bundle"}
        if a.get("bundle"):
            light["bundleCount"] = sum(not i.get("standalone") for i in a["bundle"]["items"])
        light["hasAnalysis"] = bool(a.get("analysis"))
        stamp = a.get("updated") or a.get("published") or iso(now())
        if stamp >= cutoff or a.get("analysisType") == "handmatig":
            recent.append(light)
        else:
            archive.setdefault(stamp[:4], []).append(light)
    for f in DATA.glob("archive-*.json"):
        f.unlink()
    for year, items in archive.items():
        dump(DATA / f"archive-{year}.json", {"articles": items})
    dump(DATA / "index.json", {"generated": iso(now()), "archives": sorted(archive), "articles": recent})
