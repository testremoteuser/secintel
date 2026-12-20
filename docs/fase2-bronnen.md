# Overzicht van alle 69 bronnen

Gegenereerd door `tests/tools/make_source_doc.py` uit `pipeline/sources.json`, de laatste echte run (`status.json`) en `source-health.json` (indien aanwezig).

- **werkend, levert berichten**: 31
- **niet werkend (fout of geen feed gevonden)**: 11
- **werkend, geen berichten in het venster**: 10
- **niet toegankelijk (403, niet omzeild)**: 6
- **nieuw/gewijzigd, feed gelezen en geldig (nog geen run)**: 3
- **nieuw/gewijzigd, nog niet bevestigd (theoretisch)**: 3
- **alleen zoekactie (inactief zonder API-sleutel)**: 3
- **geen feed beschikbaar**: 1
- **handmatig (bewust niet gekoppeld)**: 1

| Bron | id | Regio | Classificatie | Bewijs | Artikelen | Opmerking |
|---|---|---|---|---|---|---|
| NCSC-NL beveiligingsadviezen | ncsc-adv | NL | werkend, levert berichten | echte run: ok | 29 |  |
| DIVD CSIRT | divd | NL | nieuw/gewijzigd, feed gelezen en geldig (nog geen run) | feed gelezen op 20-12-2026 | 0 | Nederlandse stichting voor coördinated vulnerability disclosure. Feed op 20-12-2026 gelezen: geldige RSS 2.0, 21+ items met CVE-meldingen en |
| NCSC-NL nieuws | ncsc-news | NL | werkend, levert berichten | echte run: ok | 19 |  |
| Digital Trust Center | dtc | NL | nieuw/gewijzigd, feed gelezen en geldig (nog geen run) | feed gelezen op 20-12-2026 | 0 | Feed door de site zelf aangekondigd (voettekst) en op 20-12-2026 gelezen: geldige RSS 2.0, ca. 200 items; datumnotatie niet RFC 822 (nu onde |
| Rijksoverheid | rijk | NL | niet werkend (fout of geen feed gevonden) | geen werkende feed (HTTPSConnectionPool(host='feeds.rijksoverheid.nl', port=443) | 0 | Ingestelde feed geeft verbindingsfouten vanaf GitHub. feeds.government.nl/news.rss werkt wel maar is Engelstalig, algemeen en laatst bijgewe |
| Autoriteit Persoonsgegevens | ap | NL | nieuw/gewijzigd, nog niet bevestigd (theoretisch) | alleen derde partij; niet live getest | 0 | Feed-URL niet rechtstreeks kunnen ophalen vanuit de ontwikkelomgeving; wel door een derde partij (Feeder) als actieve AP-feed met recente be |
| Informatiebeveiligingsdienst (IBD) | ibd | NL | niet toegankelijk (403, niet omzeild) | echte run: 403 | 0 | 403 Forbidden. Niet omzeild. |
| VNG | vng | NL | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| BIO-overheid | bio | NL | niet toegankelijk (403, niet omzeild) | echte run: 403 | 1 | 403 Forbidden. Niet omzeild. |
| Rijksinspectie Digitale Infrastructuur | rdi | NL | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| NEN | nen | NL | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| NCTV (o.a. Cybersecuritystrategie) | nctv | NL | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| Security.nl | security-nl | NL | werkend, levert berichten | echte run: ok | 61 |  |
| Tweakers | tweakers | NL | nieuw/gewijzigd, nog niet bevestigd (theoretisch) | alleen derde partij; niet live getest | 0 | De ingestelde Feedburner-feed levert sinds lange tijd niets meer (derde partij: 'geen bericht in meer dan een jaar'; eigen run 20-12: ok, 0  |
| ENISA | enisa | EU | geen feed beschikbaar | bron biedt geen feed | 0 | ENISA biedt geen eigen RSS-feed aan (alleen via derde partijen). Geen scraping toegepast; bron blijft handmatig volgen. |
| CERT-EU advisories | cert-eu | EU | werkend, levert berichten | echte run: ok | 4 |  |
| European Commission - Digital Strategy | ec | EU | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| EUR-Lex | eurlex | EU | alleen zoekactie (inactief zonder API-sleutel) | geen feed | 0 | Geen algemene feed; via aanvullende zoekactie EU-wetgeving. |
| European Data Protection Board | edpb | EU | nieuw/gewijzigd, feed gelezen en geldig (nog geen run) | feed gelezen op 20-12-2026 | 0 | Door de EDPB aangekondigde feed, op 20-12-2026 gelezen: geldige RSS 2.0, 10 items met beschrijving; laatste item 25-11-2026 (lage frequentie |
| Europol | europol | EU | nieuw/gewijzigd, nog niet bevestigd (theoretisch) | alleen derde partij; niet live getest | 0 | Feed-URL niet rechtstreeks kunnen ophalen vanuit de ontwikkelomgeving; wel door een derde partij (Feeder) als antwoordende Europol-feed met  |
| European Cybersecurity Certification Group | eccg | EU | alleen zoekactie (inactief zonder API-sleutel) | geen feed | 0 | Via aanvullende zoekactie. |
| CERT-FR | cert-fr | EU | werkend, levert berichten | echte run: ok | 12 |  |
| BSI / CERT-Bund | bsi | EU | werkend, levert berichten | echte run: ok | 457 |  |
| CCB België | cert-be | EU | niet toegankelijk (403, niet omzeild) | echte run: 403 | 0 | 403 Forbidden bij CCB België. Niet omzeild. |
| CISA Known Exploited Vulnerabilities | cisa-kev | INT | werkend, levert berichten | echte run: ok | 37 |  |
| CISA advisories | cisa | INT | werkend, levert berichten | echte run: ok | 31 |  |
| UK NCSC | ncsc-uk | INT | werkend, geen berichten in het venster | echte run: ok | 1 |  |
| Australian Cyber Security Centre | acsc | INT | niet toegankelijk (403, niet omzeild) | echte run: 403 | 0 | 403 Forbidden. Niet omzeild. |
| NIST cybersecurity | nist | INT | werkend, levert berichten | echte run: ok | 1 |  |
| MITRE (ATT&CK en CVE) | mitre | INT | werkend, geen berichten in het venster | echte run: ok | 0 |  |
| FIRST | first | INT | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| SANS Internet Storm Center | sans | INT | werkend, levert berichten | echte run: ok | 9 |  |
| FBI Cyber | fbi | INT | werkend, levert berichten | echte run: ok | 1 | feed automatisch gevonden |
| NSA Cybersecurity | nsa | INT | niet toegankelijk (403, niet omzeild) | echte run: 403 | 0 | 403 Forbidden. Niet omzeild. |
| Google Threat Intelligence / Mandiant | google-ti | INT | werkend, geen berichten in het venster | echte run: ok | 0 | Status 'ok' in de run van 20-12-2026; 0 berichten in het venster omdat de laatste berichten ouder zijn dan 7 dagen. |
| Cisco Talos | talos | INT | werkend, levert berichten | echte run: ok | 2 |  |
| CrowdStrike | crowdstrike | INT | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| Palo Alto Unit 42 | unit42 | INT | werkend, levert berichten | echte run: ok | 4 |  |
| Semperis (identity-onderzoek) | semperis | INT | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| SpecterOps | specterops | INT | werkend, geen berichten in het venster | echte run: ok | 0 | Autodiscovery koos in de echte run de podcastfeed (specterops.io/feed/podcast, 0 berichten). De blogfeed is niet geverifieerd en daarom niet |
| watchTowr Labs | watchtowr | INT | werkend, geen berichten in het venster | echte run: ok | 0 |  |
| Rapid7 | rapid7 | INT | werkend, levert berichten | echte run: ok | 6 | feed automatisch gevonden |
| BleepingComputer | bleeping | INT | werkend, levert berichten | echte run: ok | 27 |  |
| The Hacker News | thn | INT | werkend, levert berichten | echte run: ok | 50 |  |
| SecurityWeek | secweek | INT | werkend, levert berichten | echte run: ok | 20 |  |
| Dark Reading | darkreading | INT | werkend, levert berichten | echte run: ok | 19 |  |
| The Record | record | INT | werkend, levert berichten | echte run: ok | 12 |  |
| Krebs on Security | krebs | INT | werkend, geen berichten in het venster | echte run: ok | 1 |  |
| Ars Technica Security | ars | INT | werkend, levert berichten | echte run: ok | 2 |  |
| CyberScoop | cyberscoop | INT | werkend, levert berichten | echte run: ok | 12 |  |
| Help Net Security | helpnet | INT | werkend, levert berichten | echte run: ok | 23 |  |
| SC Media | scmedia | INT | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| Cybernews | cybernews | INT | niet toegankelijk (403, niet omzeild) | echte run: 403 | 0 | 403 Forbidden. Niet omzeild. |
| Infosecurity Magazine | infosec | INT | werkend, levert berichten | echte run: ok | 22 |  |
| Microsoft Security Blog | ms-secblog | INT | werkend, levert berichten | echte run: ok | 8 |  |
| MSRC blog | msrc-blog | INT | niet werkend (fout of geen feed gevonden) | website kondigt geen feed aan | 0 | website kondigt geen feed aan |
| Microsoft Security Update Guide | msrc-sug | INT | werkend, levert berichten | echte run: ok | 521 |  |
| Microsoft 365 Roadmap | m365-roadmap | INT | werkend, geen berichten in het venster | echte run: ok | 4 |  |
| Azure updates | azure-updates | INT | werkend, levert berichten | echte run: ok | 1 |  |
| Microsoft Entra Blog | tc-entra | INT | werkend, geen berichten in het venster | echte run: ok | 0 |  |
| Microsoft Defender XDR Blog | tc-defender | INT | werkend, levert berichten | echte run: ok | 2 |  |
| Microsoft Sentinel Blog | tc-sentinel | INT | werkend, levert berichten | echte run: ok | 2 |  |
| Microsoft Intune Blog | tc-intune | INT | werkend, levert berichten | echte run: ok | 1 |  |
| Microsoft Purview Blog | tc-purview | INT | werkend, geen berichten in het venster | echte run: ok | 0 |  |
| Microsoft Security Community Blog | tc-community | INT | werkend, levert berichten | echte run: ok | 2 |  |
| Security Copilot Blog | tc-copilot | INT | werkend, geen berichten in het venster | echte run: ok | 0 |  |
| Exchange Team Blog | tc-exchange | INT | werkend, levert berichten | echte run: ok | 5 |  |
| Microsoft Learn (What's new) | ms-learn | INT | alleen zoekactie (inactief zonder API-sleutel) | geen feed | 0 | Via aanvullende zoekactie en als documentatiebron bij analyses. |
| Microsoft 365 Message Center | m365-mc | INT | handmatig (bewust niet gekoppeld) | geen feed | 0 | Alleen zichtbaar binnen een tenant. Bewust niet gekoppeld: tenantgegevens horen niet op een publieke site. |
