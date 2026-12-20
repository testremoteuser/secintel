"""Bundelpagina in een echte browser (wordt overgeslagen zonder playwright). Draait op een tijdelijke site."""
import functools, http.server, json, shutil, threading

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

from conftest import MSRC, ROOT, now_rfc, rss, source, write_sources  # noqa: E402


@pytest.fixture
def served(pipe, net):
    when = now_rfc(pipe)
    titles = [("CVE-2026-1001", "Chromium CVE-2026-1001: Use after free in Canvas in Google Chrome"), ("CVE-2026-1002", "Chromium CVE-2026-1002: Heap overflow in WebRTC in Google Chrome"),
              ("CVE-2026-2001", "CVE-2026-2001 Azure Monitor Agent Information Disclosure Vulnerability")]
    net.feeds["https://msrc.test/feed"] = rss(*[(t, MSRC + c, "This CVE was assigned by Chrome." if "Chromium" in t else "Azure.", when) for c, t in titles])
    write_sources(pipe, source(pipe, "msrc", "https://msrc.test/feed", primary=True))
    assert pipe.run.main() == 0
    for f in (ROOT / "site").iterdir():  # echte site-bestanden, tijdelijke gegevens
        if f.is_file():
            shutil.copy(f, pipe.root / "site" / f.name)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(pipe.root / "site"))
    handler.log_message = lambda *a, **k: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield pipe, f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_bundelpagina_zoeken_filteren_en_links(served):
    pipe, url = served
    bundle = next(a for a in pipe.common.load_all() if a.get("kind") == "bundel" and "Chromium" in a["title"])
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={"width": 390, "height": 800})
        pg.on("pageerror", lambda e: errors.append(str(e)))
        pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        pg.goto(url + "#/a/" + bundle["id"])
        pg.wait_for_selector("#blist > li")
        assert pg.locator("#blist > li").count() == 2 and pg.inner_text("#bcount") == "2 van 2 zichtbaar"
        pg.fill("#bq", "cve-2026-1002")  # zoeken mag niet crashen op de geneste beoordelingslijst
        assert pg.inner_text("#bcount") == "1 van 2 zichtbaar"
        pg.fill("#bq", "")
        pg.select_option("#bprio", "Hoog")
        assert pg.inner_text("#bcount") == "0 van 2 zichtbaar"
        pg.select_option("#bprio", "")
        pg.select_option("#bprod", "Chromium")
        assert pg.inner_text("#bcount") == "2 van 2 zichtbaar"
        hrefs = pg.locator("#blist > li").first.locator("a").evaluate_all("a=>a.map(x=>x.href)")
        assert any(h.startswith(MSRC) for h in hrefs) and any("nvd.nist.gov/vuln/detail/CVE-2026-100" in h for h in hrefs)
        assert not pg.evaluate("document.documentElement.scrollWidth > window.innerWidth")  # geen horizontale scroll op mobiel
        pg.goto(url + "#/feed")
        pg.wait_for_selector("#results .card")
        assert "Bundel" in pg.inner_text("#results")
        b.close()
    assert errors == []
