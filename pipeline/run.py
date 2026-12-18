"""Dagelijkse pipeline. Gebruik: python pipeline/run.py"""
import os, sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import analyze, collect, translate
from common import (DATA, ROOT, article_id, assess, classify, dump, find_duplicate, iso, load, load_all, now,
                    parse_iso, save_all)

ORDER = {"Kritiek": 0, "Hoog": 1, "Gemiddeld": 2, "Laag": 3}


def source_entry(item):
    s = item["source"]
    return {"name": s["name"], "url": item["url"], "title": item["title"], "published": item["published"],
            "primary": s.get("primary", False), "type": s.get("sourceType", ""), "reliability": s.get("reliability", 3)}


def merge(items, articles):
    """Stap 4-6: categoriseren, dubbele berichten samenvoegen, primaire bron kiezen."""
    stamp, new, changed = iso(now()), [], []
    # Primaire en betrouwbare bronnen eerst, zodat zij titel en basis leveren.
    items.sort(key=lambda i: (not i["source"].get("primary"), -i["source"].get("reliability", 3), i["published"]))
    for it in items:
        source = it["source"]
        text = f"{it['title']} {it['text']}"
        art = find_duplicate(it, articles)
        if art is None:
            art = {"id": article_id(it["url"]), "title": it["title"], "summary": short(it["text"]),
                   "categories": classify(text, source), "region": source.get("region", "INT"),
                   "published": it["published"], "updated": it["published"], "firstSeen": stamp, "eventDate": "",
                   "sources": [source_entry(it)], "cves": it.get("cves", [])[:30], "severity": {},
                   "likelihood": {"kev": bool(it.get("kev"))}, "legalStatus": "", "analysis": None,
                   "analysisType": "automatisch", "updates": [], "_text": text}
            articles.append(art)
            new.append(art)
            continue
        if any(s["url"] == it["url"] for s in art["sources"]):
            continue
        fresh_cves = [c for c in it.get("cves", []) if c not in art["cves"]]
        newly_kev = it.get("kev") and not art["likelihood"].get("kev")
        art["sources"].append(source_entry(it))
        art["cves"] = (art["cves"] + fresh_cves)[:30]
        art["published"] = min(art["published"], it["published"])
        art["updated"] = max(art["updated"], it["published"])
        art["likelihood"]["kev"] = bool(art["likelihood"].get("kev") or it.get("kev"))
        art["categories"] = sorted(set(art["categories"]) | set(classify(text, source)))
        art["_text"] = art.get("_text", "{title} {summary}".format(**art.get("original", art))) + " " + text
        art["updates"].append({"date": it["published"], "note": f"Aanvullende berichtgeving: {source['name']}"
                               + (" (nu in CISA KEV)" if newly_kev else "")})
        if newly_kev and art["analysisType"] == "ai":
            art["reanalyze"] = True
        changed.append(art)
    return new, changed


def short(text, limit=320):
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0] + "…"


def rescore(arts):
    for a in arts:
        text = a.pop("_text", f"{a['title']} {a['summary']}")
        if a["analysisType"] == "automatisch":  # handmatige en AI-oordelen niet overschrijven
            assess(a, text)


def run_analyses(articles, limit, errors):
    """Stap 8-10 voor de belangrijkste artikelen zonder analyse."""
    cutoff = now() - timedelta(days=4)
    queue = [a for a in articles if (not a.get("analysis") or a.get("reanalyze"))
             and (parse_iso(a["updated"]) or now()) >= cutoff]
    queue.sort(key=lambda a: (ORDER[a["priority"]], -a["relevance"]["score"], -len(a["sources"])))
    done = 0
    for a in queue[:limit]:
        ranked = sorted(a["sources"], key=lambda s: (not s["primary"], -s["reliability"]))[:4]
        texts = [(s, collect.page_text(s["url"]) or f"{s['title']}. {a['summary']}") for s in ranked]
        try:
            result = analyze.analyze(a, texts)
        except Exception as exc:
            errors.append(f"Analyse '{a['title'][:60]}': {str(exc)[:200]}")
            continue
        for key in ("title", "summary", "eventDate", "categories", "legalStatus", "priority", "priorityReason",
                    "relevance", "impact", "actionRequired"):
            a[key] = result.pop(key)
        a["analysis"], a["analysisType"] = result, "ai"
        a.pop("reanalyze", None)
        done += 1
    return done


def main():
    sources = load(ROOT / "pipeline" / "sources.json", [])
    previous = load(DATA / "status.json", {})
    last = parse_iso(previous.get("lastSuccess"))
    # Bij een gemiste run verder terugkijken (maximaal 14 dagen).
    hours = min(336, max(72, int((now() - last).total_seconds() / 3600) + 24)) if last else 72

    items, status = collect.collect(sources, hours)
    errors = []
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    if has_key and os.environ.get("ENABLE_SEARCH", "1") == "1":
        found, errs = analyze.discover()
        cutoff = now() - timedelta(hours=hours)
        items += [f for f in found if (parse_iso(f["published"]) or cutoff) >= cutoff]
        errors += errs

    articles = load_all()
    new, changed = merge(items, articles)
    errors += collect.enrich_cves(new + changed)
    rescore(new + changed)
    analyzed = run_analyses(articles, int(os.environ.get("MAX_ANALYSES", "3")), errors) if has_key else 0
    for a in articles:
        a.pop("_text", None)
    translated = 0
    if os.environ.get("TRANSLATE") == "1":
        try:
            translated = translate.translate_articles(articles)
        except Exception as exc:
            errors.append(f"Vertaling: {str(exc)[:1500]}")
    print(f"Vertaald: {translated}")
    save_all(articles)

    old = {s["id"]: s for s in previous.get("sources", [])}
    for s in status:
        s.setdefault("lastSuccess", old.get(s["id"], {}).get("lastSuccess"))
    ok = sum(s["state"] == "ok" for s in status)
    failed = sum(s["state"] == "fout" for s in status)
    success = ok > 0
    dump(DATA / "status.json", {
        "lastRun": iso(now()), "lastSuccess": iso(now()) if success else previous.get("lastSuccess"),
        "ok": ok, "failed": failed, "new": len(new), "updated": len(changed), "analyzed": analyzed,
        "aiEnabled": has_key, "errors": errors[:30], "sources": status})
    dump(DATA / "sources.json", sources)
    print(f"Bronnen ok={ok} fout={failed} | nieuw={len(new)} bijgewerkt={len(changed)} analyses={analyzed}")
    for e in errors:
        print("  !", e)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
