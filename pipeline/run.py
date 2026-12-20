"""Dagelijkse pipeline. Gebruik: python pipeline/run.py"""
import os, sys, time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import analyze, collect, health, msrc, translate
from common import (DATA, ROOT, article_id, assess, canonical_url, classify, dump, find_duplicate, iso, load, load_all, now,
                    parse_iso, save_all)

ORDER = {"Kritiek": 0, "Hoog": 1, "Gemiddeld": 2, "Laag": 3}


def source_entry(item):
    s = item["source"]
    return {"name": s["name"], "url": item["url"], "title": item["title"], "published": item["published"],
            "primary": s.get("primary", False), "type": s.get("sourceType", ""), "reliability": s.get("reliability", 3)}


def merge(items, articles, stats=None):
    """Stap 4-6: categoriseren, dubbele berichten samenvoegen, primaire bron kiezen."""
    stamp, new, changed = iso(now()), [], []
    # Primaire en betrouwbare bronnen eerst, zodat zij titel en basis leveren.
    items.sort(key=lambda i: (not i["source"].get("primary"), -i["source"].get("reliability", 3), i["published"]))
    stats = {} if stats is None else stats
    for it in items:
        source = it["source"]
        text = f"{it['title']} {it['text']}"
        art = find_duplicate(it, articles)
        row = stats.setdefault(source["id"], {"new": 0, "merged": 0, "knownUrl": 0})
        if art is None:
            row["new"] += 1
            art = {"id": article_id(it["url"]), "title": it["title"], "summary": short(it["text"]),
                   "categories": classify(text, source), "region": source.get("region", "INT"),
                   "published": it["published"], "updated": it["published"], "firstSeen": stamp, "eventDate": "",
                   "sources": [source_entry(it)], "cves": it.get("cves", [])[:30], "severity": {},
                   "likelihood": {"kev": bool(it.get("kev"))}, "legalStatus": "", "analysis": None,
                   "analysisType": "automatisch", "updates": [], "_text": text}
            articles.append(art)
            new.append(art)
            continue
        if any(canonical_url(s["url"]) == canonical_url(it["url"]) for s in art["sources"]):  # ook met trackingparameters dezelfde pagina
            row["knownUrl"] += 1  # al eerder opgehaald
            continue
        row["merged"] += 1  # dubbel bericht: samengevoegd met een bestaand artikel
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


def review_queue(old, fresh, articles):
    """Grensgevallen van gefilterde bronnen die geen artikel zijn geworden: handmatig te beoordelen. 30 dagen, maximaal 150."""
    known = {canonical_url(s["url"]) for a in articles for s in a.get("sources", [])}
    cutoff = iso(now() - timedelta(days=30))
    seen, out = set(), []
    for it in fresh + old.get("items", []):
        key = canonical_url(it["url"])
        if key in seen or key in known or (it.get("published") or "") < cutoff:
            continue
        seen.add(key)
        out.append(it)
    out.sort(key=lambda i: i.get("published") or "", reverse=True)
    return {"updated": iso(now()), "items": out[:150]}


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
    started = time.monotonic()
    sources = load(ROOT / "pipeline" / "sources.json", [])
    previous = load(DATA / "status.json", {})
    last = parse_iso(previous.get("lastSuccess"))
    # Bij een gemiste run verder terugkijken (maximaal 14 dagen).
    hours = min(336, max(72, int((now() - last).total_seconds() / 3600) + 24)) if last else 72

    hp = DATA / "source-health.json"
    old_health = load(hp, {})
    skip = health.skip_list(old_health, sources, now())  # o.a. 403's niet dagelijks opnieuw proberen
    collect.REVIEW.clear()
    items, status = collect.collect(sources, hours, skip=skip)
    errors = []
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))
    if has_key and os.environ.get("ENABLE_SEARCH", "1") == "1":
        found, errs = analyze.discover()
        cutoff = now() - timedelta(hours=hours)
        items += [f for f in found if (parse_iso(f["published"]) or cutoff) >= cutoff]
        errors += errs

    articles = load_all()
    msrc_cfg = msrc.load_config()
    before = len(items)
    items = msrc.drop_known(items, articles)  # al gebundeld: niet opnieuw als los bericht
    dropped = before - len(items)
    per_source = {}
    new, changed = merge(items, articles, per_source)
    nvd = collect.Nvd(budget=25 + msrc_cfg.get("nvdPerRun", 10))  # één client: geen dubbele NVD-aanvragen in deze run
    try:  # verrijking is aanvullend: een API-fout mag de run nooit laten mislukken
        errors += collect.enrich_cves(new + changed, nvd=nvd)
    except Exception as exc:
        errors.append(f"Verrijking (CVSS/EPSS): {type(exc).__name__}: {str(exc)[:200]}")
    rescore(new + changed)
    def refresh():  # een API-fout mag de run nooit laten mislukken; bestaande gegevens blijven dan staan
        try:
            errors.extend(collect.refresh_items(msrc.open_items(articles, msrc_cfg), msrc_cfg.get("nvdPerRun", 10), nvd=nvd))
        except Exception as exc:
            errors.append(f"Verversing bundelitems: {type(exc).__name__}: {str(exc)[:200]}")

    try:  # een fout in de bundeling mag de nieuwsverzameling nooit laten mislukken
        refresh()  # bestaande items
        msrc_stats = msrc.bundle(articles, msrc_cfg, kev_ids=collect.KEV_IDS)
        refresh()  # nieuw gevormde items krijgen meteen EPSS en CVSS; daarna herbeoordeling in dezelfde run
        again = msrc.bundle(articles, msrc_cfg, kev_ids=collect.KEV_IDS)
        msrc_stats.update(bundles=again["bundles"], cves=again["cves"], linked=again["linked"], promoted=msrc_stats["promoted"] + again["promoted"])
    except Exception as exc:
        errors.append(f"MSRC-bundeling: {str(exc)[:300]}")
        msrc_stats = {"error": True}
    analyzed = run_analyses(articles, int(os.environ.get("MAX_ANALYSES", "3")), errors) if has_key else 0
    for a in articles:
        a.pop("_text", None)
    translated = 0
    if os.environ.get("TRANSLATE") == "1":
        try:
            translated = translate.translate_articles(articles)
        except Exception as exc:
            import traceback
            errors.append(f"Vertaling: {str(exc)[:1500]}")
            errors.append("Vertaling traceback: " + " | ".join(traceback.format_exc().splitlines()[-12:])[:2500])
    print(f"Vertaald: {translated}")
    save_all(articles)

    old = {s["id"]: s for s in previous.get("sources", [])}
    for s in status:
        s.setdefault("lastSuccess", old.get(s["id"], {}).get("lastSuccess"))
    for s in status:
        s["new"] = per_source.get(s["id"], {}).get("new", 0)
        s["merged"] = per_source.get(s["id"], {}).get("merged", 0)
        s["knownUrl"] = per_source.get(s["id"], {}).get("knownUrl", 0)
    try:  # monitoring is aanvullend en mag een run nooit laten mislukken
        dump(hp, health.update(old_health, status, per_source, iso(now())))
        dump(DATA / "review-queue.json", review_queue(load(DATA / "review-queue.json", {}), collect.REVIEW, articles))
    except Exception as exc:
        errors.append(f"Bronmonitoring: {type(exc).__name__}: {str(exc)[:200]}")
    ok = sum(s["state"] == "ok" for s in status)
    failed = sum(s["state"] == "fout" for s in status)
    success = ok > 0
    dump(DATA / "status.json", {
        "lastRun": iso(now()), "lastSuccess": iso(now()) if success else previous.get("lastSuccess"),
        "ok": ok, "failed": failed, "new": len(new), "updated": len(changed), "analyzed": analyzed,
        "aiEnabled": has_key, "msrc": msrc_stats, "durationSeconds": round(time.monotonic() - started, 1),
        "duplicatesMerged": sum(v["merged"] for v in per_source.values()), "alreadyKnown": sum(v["knownUrl"] for v in per_source.values()), "alreadyBundled": dropped, "errors": errors[:30], "sources": status})
    dump(DATA / "sources.json", sources)
    print(f"MSRC: {msrc_stats}")
    print(f"Bronnen ok={ok} fout={failed} | nieuw={len(new)} bijgewerkt={len(changed)} analyses={analyzed}")
    for e in errors:
        print("  !", e)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
