"""Functionele regressietest: draait op een site-map en print meetwaarden. Gebruik: regress.py <site-map> <poort>"""
import subprocess, sys, time, json
from playwright.sync_api import sync_playwright
site, port = sys.argv[1], sys.argv[2]
srv = subprocess.Popen([sys.executable, "-m", "http.server", port, "-d", site], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
R = {}; errs = []
HAND = ["445187e72cb0", "1ce9b282ffc5", "f9c7d4fec16a", "b4bc361e2f2d"]
try:
  with sync_playwright() as p:
    b = p.chromium.launch(); c = b.new_context(viewport={"width": 1200, "height": 900}, permissions=["clipboard-read", "clipboard-write"]); pg = c.new_page()
    pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None); pg.on("pageerror", lambda e: errs.append(str(e)))
    u = f"http://localhost:{port}/"
    # 1 Dashboard
    pg.goto(u); pg.wait_for_selector(".log"); pg.wait_for_timeout(800); R["dash.lead_text"] = pg.inner_text("#lead-actions")[:120] if pg.locator("#lead-actions").count() else None
    R["dash.log"] = bool(pg.locator(".log").count()); R["dash.lead_items"] = pg.locator("#lead-actions li").count()
    pg.click("[data-tab=microsoft]"); R["dash.tab_microsoft_cards"] = pg.locator("#topics .card").count(); pg.click("[data-tab=alles]"); R["dash.tab_alles_cards"] = pg.locator("#topics .card").count()
    R["nav.links"] = pg.locator("header nav a").all_inner_texts()
    # 2 Nieuws
    pg.goto(u + "#/feed"); pg.wait_for_selector("#results .card"); R["feed.cards_default"] = pg.locator("#results .card").count(); R["feed.summary"] = pg.inner_text("#results p")
    pg.fill("input[name=q]", "syncjacking"); R["feed.search_syncjacking"] = pg.inner_text("#results p")
    pg.fill("input[name=q]", "CVE-2026-145693"); R["feed.search_cve_exchange"] = pg.inner_text("#results p")
    pg.fill("input[name=q]", "")
    for sel in pg.locator("form select, #filters select, select").evaluate_all("els=>els.map(e=>e.name)"):
        opts = pg.locator(f"select[name={sel}] option").evaluate_all("o=>o.map(x=>x.value)")
        for v in [o for o in opts if o][:3]:
            pg.select_option(f"select[name={sel}]", v); R[f"feed.filter.{sel}={v}"] = pg.inner_text("#results p")
        pg.select_option(f"select[name={sel}]", "")
    pg.goto(u + "#/feed?groep=wet"); pg.wait_for_selector("#results .card"); R["feed.groep_wet"] = pg.locator("#results .card").count()
    # 3 Handgeschreven artikelen: inhoud + opvolging
    for i in HAND:
        pg.goto(u + "#/a/" + i); pg.wait_for_selector("textarea")
        R[f"art.{i}.h1"] = pg.inner_text("h1"); R[f"art.{i}.jump"] = pg.locator("#jump button").all_inner_texts(); R[f"art.{i}.boxes"] = pg.locator("section.box, section.eli5").count(); R[f"art.{i}.words"] = len(pg.inner_text(".article").split())
    pg.goto(u + "#/a/" + HAND[0]); pg.wait_for_selector("textarea"); pg.click("[data-toggle=fav]"); pg.wait_for_timeout(150); pg.click("[data-toggle=done]"); pg.wait_for_timeout(150); pg.fill("#note", "regressietest"); pg.reload(); pg.wait_for_selector("textarea")
    R["follow.persist"] = [pg.input_value("#note"), pg.get_attribute("[data-toggle=fav]", "aria-pressed"), pg.get_attribute("[data-toggle=done]", "aria-pressed")]
    # 4 Verbanden
    pg.goto(u + "#/verbanden"); pg.wait_for_selector(".map"); R["verb.edges"] = pg.locator(".edge").count(); R["verb.nodes"] = pg.locator(".node").count()
    pg.locator(".node.theme").first.click(); R["verb.edges_on_after_click"] = pg.locator(".edge.on").count(); R["verb.story_btn"] = pg.locator("#copy-story").count()
    pg.click("#copy-story"); R["verb.copy"] = pg.inner_text("#copy-story")
    # 5 Opvolging + Bronnen
    pg.goto(u + "#/opvolging"); pg.wait_for_selector("#export"); R["opv.cards"] = pg.locator(".card").count(); R["opv.import"] = pg.locator("#import, input[type=file]").count()
    pg.goto(u + "#/bronnen"); pg.wait_for_selector("table"); R["bronnen.rows"] = pg.locator("tr").count() - 1
    # donker + mobiel
    d = b.new_page(viewport={"width": 1200, "height": 900}, color_scheme="dark"); d.goto(u); d.wait_for_selector(".log"); R["dark.bg"] = d.evaluate("getComputedStyle(document.body).backgroundColor")
    m = b.new_page(viewport={"width": 390, "height": 844}); m.on("pageerror", lambda e: errs.append(str(e)))
    for h in ["#/", "#/feed", "#/verbanden", "#/opvolging", "#/bronnen", "#/a/" + HAND[0]]:
        m.goto(u + h); m.wait_for_timeout(700); R[f"mobiel.overflow.{h}"] = m.evaluate("document.documentElement.scrollWidth-innerWidth")
    R["console.fouten"] = errs
    b.close()
finally: srv.terminate()
json.dump(R, open(sys.argv[3], "w"), ensure_ascii=False, indent=1, sort_keys=True)
