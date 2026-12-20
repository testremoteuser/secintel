"""Securityfilter van de gefilterde bronnen (Tweakers, AP, Europol, enz.): hard filter, grensgevallen en irrelevant."""
import json

import pytest

from conftest import now_rfc, rss, source, write_sources

HARD, REVIEW, DROP = "hard", "review", "weg"
CASES = [
    # Nederlandse gemeentelijke incidenten
    ("Gemeente Hof van Twente getroffen door ransomware, systemen offline", "", HARD),
    ("Gemeente legt systemen plat na aanval op ICT-leverancier", "Burgers kunnen geen paspoort aanvragen", HARD),
    ("Storing bij gemeente: website en telefoon niet bereikbaar", "Oorzaak wordt onderzocht", REVIEW),
    ("Gemeenteraad bespreekt nieuwe parkeerregels", "", DROP),
    ("Wijziging openingstijden loket", "Het loket is dinsdag dicht.", DROP),
    # datalekken en privacy
    ("Datalek bij zorgverlener: patiëntgegevens van 10.000 mensen ingezien", "", HARD),
    ("AP legt boete op wegens te late melding", "Autoriteit Persoonsgegevens beboet bedrijf voor te late melding van een datalek", HARD),
    ("Boete voor ongeoorloofd delen van medische gegevens met derden", "De toezichthouder oordeelt dat de verwerking onrechtmatig was", REVIEW),
    ("AVG-boete voor te lang bewaren van sollicitatiegegevens", "", HARD),
    # ransomware, identiteit, phishing
    ("Phishingmail namens bank steelt inloggegevens", "", HARD),
    ("Aanvallers misbruiken OAuth-apps om Microsoft 365-accounts over te nemen", "", HARD),
    ("Wachtwoordmanager lekt gebruikersgegevens", "", REVIEW),
    ("Tweefactorauthenticatie wordt verplicht voor DigiD", "", REVIEW),
    # Microsoft 365, Entra ID en cloud
    ("Entra ID Conditional Access nu verplicht voor beheerders", "", HARD),
    ("Kritieke kwetsbaarheid in Azure AD Connect", "", HARD),
    ("Microsoft Defender for Endpoint krijgt nieuwe detectie", "", HARD),
    ("Misconfigured S3 bucket exposes customer records", "Cloud storage left open", REVIEW),
    # NIS2 / AVG
    ("NIS2: wat betekent de Cyberbeveiligingswet voor gemeenten?", "", HARD),
    # AI-security
    ("Researchers show prompt injection in AI coding assistant", "", HARD),
    ("Jailbreak bij AI-chatbot lekt systeemprompt", "LLM geeft interne instructies prijs", REVIEW),
    # supply chain
    ("Malicious npm packages hit developers in supply chain attack", "", HARD),
    ("Backdoor ontdekt in populaire open-source bibliotheek", "Maintainer account was overgenomen", HARD),
    # criminaliteit / Europol
    ("Europol ontmantelt botnet, vier verdachten aangehouden", "", HARD),
    ("Hackers stelen gegevens van 2 miljoen klanten van webshop", "", HARD),
    ("Betaalprovider Adyen getroffen door meerdere ddos-aanvallen", "", HARD),
    # irrelevant (valse treffers vermijden)
    ("Centrale bank houdt rente gelijk", "Entrance van het nieuwe gebouw", DROP),
    ("Leger meldt aanval op Oekraïense stad", "", DROP),
    ("Ajax-verdediger (defender) verlengt contract", "", DROP),
    ("Nieuwe iPhone 18 krijgt snellere chip", "Tweakers review", DROP),
    ("Recept voor appeltaart", "", DROP),
    ("Politie houdt verdachten aan voor drugshandel", "", DROP),
    ("Nvidia brengt update uit voor bug die gpu-temperatuur verkeerd weergeeft", "", DROP),
]


@pytest.mark.parametrize("title,summary,expected", CASES, ids=[c[0][:50] for c in CASES])
def test_filterklasse(pipe, title, summary, expected):
    common = pipe.common
    text = title + " " + summary
    got = HARD if common.SECURITY_RX.search(text) else REVIEW if common.REVIEW_RX.search(text) else DROP
    assert got == expected


def test_grensgevallen_komen_in_wachtrij_en_niet_als_artikel(pipe, net):
    when = now_rfc(pipe)
    net.feeds["https://t.test/feed"] = rss(("Hackers stelen klantgegevens van webshop", "https://t.test/1", "x", when),
                                           ("Storing bij gemeente: website niet bereikbaar", "https://t.test/2", "Oorzaak wordt onderzocht", when),
                                           ("Recept voor appeltaart", "https://t.test/3", "Lekker.", when))
    write_sources(pipe, source(pipe, "t", "https://t.test/feed", region="NL", filter=True))
    assert pipe.run.main() == 0
    arts = [a for a in pipe.common.load_all() if a["analysisType"] == "automatisch"]
    assert [a["title"] for a in arts] == ["Hackers stelen klantgegevens van webshop"]
    queue = json.loads((pipe.root / "site/data/review-queue.json").read_text())["items"]
    assert [i["url"] for i in queue] == ["https://t.test/2"] and queue[0]["source"] == "T"
    row = json.loads((pipe.root / "site/data/status.json").read_text())["sources"][0]
    assert row["counts"]["review"] == 1 and row["counts"]["filtered"] == 1 and row["counts"]["kept"] == 1
    assert pipe.run.main() == 0 and len(json.loads((pipe.root / "site/data/review-queue.json").read_text())["items"]) == 1  # geen dubbelen


def test_ongefilterde_bron_blijft_alles_opnemen_en_bestaande_artikelen_blijven(pipe, net):
    before = {a["id"] for a in pipe.common.load_all()}
    net.feeds["https://s.test/feed"] = rss(("Storing bij gemeente", "https://s.test/1", "Oorzaak onbekend", now_rfc(pipe)))
    write_sources(pipe, source(pipe, "s", "https://s.test/feed"))  # geen filter
    assert pipe.run.main() == 0
    ids = {a["id"] for a in pipe.common.load_all()}
    assert before <= ids and len(ids) == len(before) + 1


def test_reservefeed_wordt_gebruikt_als_hoofdfeed_faalt(pipe, net):
    net.feeds["https://r.test/reserve"] = rss(("Ransomware aanval", "https://r.test/1", "Ransomware.", now_rfc(pipe)))
    write_sources(pipe, source(pipe, "r", "https://r.test/niet-bestaand", fallbackFeeds=["https://r.test/reserve"]))
    assert pipe.run.main() == 0
    row = json.loads((pipe.root / "site/data/status.json").read_text())["sources"][0]
    assert row["state"] == "ok" and row["feed"] == "https://r.test/reserve" and "reservefeed" in row["note"]
