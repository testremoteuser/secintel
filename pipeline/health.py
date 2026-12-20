"""Bronmonitoring over meerdere runs. Twee gescheiden vragen:
  beschikbaarheid  = kan de feed technisch worden opgehaald?   (beschikbaar | tijdelijk gestoord | uitgevallen | geblokkeerd | nog niet werkend | nog onbekend)
  activiteit       = publiceert de bron iets bruikbaars?        (actief | rustig | leeg | stil | onbekend)
Een bron is alleen 'defect' op grond van beschikbaarheid; weinig of geen nieuws is nooit een storing.
Schrijft site/data/source-health.json. Raakt artikelen niet aan."""
from datetime import datetime, timedelta, timezone

HISTORY = 14           # runs die per bron bewaard blijven
DOWN_RUNS = 3          # zo veel opeenvolgende mislukte runs = uitgevallen (1-2 = tijdelijk gestoord)
SLOW_AFTER = 7         # na zo veel opeenvolgende mislukte runs wordt er minder vaak opnieuw geprobeerd
SLOW_DAYS = 3          # ...om de zoveel dagen
BLOCKED_DAYS = 7       # een 403 wordt hooguit eens per week opnieuw geprobeerd (niet omzeild)
ACTIVE_DAYS = 14       # laatste bruikbare bericht binnen zoveel dagen = actief
QUIET_DAYS = 60        # nieuwste bericht in de feed ouder dan zoveel dagen = stil
EMPTY_RUNS = 7         # feed die zo vaak achter elkaar helemaal leeg is = leeg


def _dt(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None
    except ValueError:
        return None


def availability(e):
    if e.get("blocked"):
        return "geblokkeerd"
    fails = e.get("failStreak", 0)
    if fails == 0:
        return "beschikbaar" if e.get("lastOk") else "nog onbekend"
    if not e.get("lastOk"):
        return "nog niet werkend" if fails >= DOWN_RUNS else "nog onbekend"
    return "uitgevallen" if fails >= DOWN_RUNS else "tijdelijk gestoord"


def activity(e, today):
    if not e.get("lastOk") or e.get("failStreak", 0) >= DOWN_RUNS:
        return "onbekend"
    useful = _dt(e.get("lastUseful"))
    if useful and today - useful <= timedelta(days=ACTIVE_DAYS):
        return "actief"
    if e.get("emptyStreak", 0) >= EMPTY_RUNS:
        return "leeg"
    newest = _dt(e.get("newestItem"))
    if newest and today - newest > timedelta(days=QUIET_DAYS):
        return "stil"
    return "rustig" if newest or e.get("ok", 0) else "onbekend"


def classify(e, today=None):
    """Samengevat label: bij een technisch probleem de beschikbaarheid, anders de activiteit."""
    today = today or datetime.now(timezone.utc)
    a = availability(e)
    return a if a not in ("beschikbaar",) else activity(e, today)


def due(entry, now):
    """Moet deze bron nu worden opgehaald? Geeft (ja/nee, reden). 403's en langdurig uitgevallen bronnen worden minder vaak
    geprobeerd; zodra de wachttijd voorbij is wordt de bron weer normaal bevraagd en na herstel automatisch weer 'beschikbaar'."""
    if not entry:
        return True, ""
    last = _dt(entry.get("lastCheck"))
    if not last:
        return True, ""
    if entry.get("blocked"):
        wait, why = timedelta(days=BLOCKED_DAYS), "403 vastgesteld; niet omzeild, hooguit wekelijks opnieuw geprobeerd"
    elif entry.get("failStreak", 0) >= SLOW_AFTER:
        wait, why = timedelta(days=SLOW_DAYS), f"{entry['failStreak']} runs achter elkaar mislukt; om de {SLOW_DAYS} dagen opnieuw geprobeerd"
    else:
        return True, ""
    if now - last < wait - timedelta(hours=2):
        return False, f"{why} (volgende poging na {(last + wait).strftime('%d-%m-%Y')}). Laatste fout: {entry.get('lastError', '')[:90]}"
    return True, ""


def skip_list(old, sources, now):
    """{bron-id: reden} voor bronnen die deze run bewust worden overgeslagen."""
    out = {}
    for s in sources:
        go, why = due((old or {}).get("sources", {}).get(s["id"]), now)
        if not go:
            out[s["id"]] = why
    return out


def update(old, status, stats, stamp):
    """old: vorige inhoud van source-health.json; status: rijen van collect.collect; stats: {bron-id: {new, merged, knownUrl}}."""
    today = _dt(stamp) or datetime.now(timezone.utc)
    sources = dict((old or {}).get("sources", {}))
    for row in status:
        if row["state"] not in ("ok", "fout"):
            continue  # uit, handmatig, zoekactie en overgeslagen tellen niet als run
        e = dict(sources.get(row["id"], {"runs": 0, "ok": 0, "fail": 0, "failStreak": 0, "emptyStreak": 0, "newTotal": 0, "mergedTotal": 0, "history": []}))
        counts, st = row.get("counts", {}), stats.get(row["id"], {})
        e["runs"] += 1
        e["lastCheck"] = stamp
        if row["state"] == "ok":
            e["ok"] += 1
            e["failStreak"], e["blocked"] = 0, False  # herstel: direct weer beschikbaar
            e["lastOk"] = stamp
            e["emptyStreak"] = e.get("emptyStreak", 0) + 1 if counts.get("found") == 0 else 0
            if counts.get("kept"):
                e["lastUseful"] = stamp
            e["newestItem"] = row.get("newestItem") or e.get("newestItem")
            e["newTotal"] += st.get("new", 0)
            e["mergedTotal"] += st.get("merged", 0)
        else:
            e["fail"] += 1
            e["failStreak"] += 1
            e["lastError"] = row.get("note", "")[:160]
            e["blocked"] = "403 Client Error" in row.get("note", "") or " 403 " in f" {row.get('note', '')} "
        e["history"] = (e.get("history", []) + [{"d": stamp, "state": row["state"], "found": counts.get("found"), "kept": counts.get("kept"),
                                                   "new": st.get("new", 0), "merged": st.get("merged", 0)}])[-HISTORY:]
        e["availability"], e["activity"] = availability(e), activity(e, today)
        e["health"] = e["availability"] if e["availability"] != "beschikbaar" else e["activity"]
        sources[row["id"]] = e
    return {"updated": stamp, "sources": sources}
