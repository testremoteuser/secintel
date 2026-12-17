# Security Intelligence Platform

Persoonlijk nieuwsplatform voor cybersecurity, privacy en wetgeving. GitHub Actions verzamelt dagelijks om 06:00 (Europe/Amsterdam), GitHub Pages toont de site.

## Installeren (ongeveer 15 minuten)

1. Maak een account op github.com en een nieuwe **publieke** repository, bijvoorbeeld `secintel`.
2. Pak de zip uit en upload alle inhoud van de map `secintel` naar de repository ("uploading an existing file").
3. De map `.github` is op veel computers verborgen. Controleer of `.github/workflows/daily.yml` in de repository staat. Zo niet: "Add file" > "Create new file", typ die naam met pad en plak de inhoud.
4. **Settings > Pages > Source: GitHub Actions**.
5. **Actions > Dagelijkse security-update > Run workflow**. Na afloop staat de link naar je site bij de job.
6. Open de pagina **Bronnen** en bekijk welke feeds niet werken.

### AI-analyse inschakelen (optioneel, betaald)

Zonder sleutel krijg je verzameling, ontdubbeling, categorieën, regelgebaseerde prioriteit en een fragment uit de bron. **Niet**: Nederlandse samenvattingen, "alsof ik 5 ben", maatregelen en actieplan voor nieuwe berichten.

1. Maak een API-sleutel op platform.claude.com (los van een Claude-abonnement) en stel daar een bestedingslimiet in.
2. In GitHub: **Settings > Secrets and variables > Actions > New repository secret**, naam `ANTHROPIC_API_KEY`.

Ruwe kostenschatting (niet gemeten), bij $2/$10 per miljoen tokens en $10 per 1.000 zoekopdrachten: ongeveer $0,25 per uitgebreide analyse en $0,50 per dag voor de aanvullende zoekactie. Standaard (3 analyses + zoeken) is dat rond **$40 per maand**. Met 1 analyse en zoeken uit rond $8. Instellen via repository-*variables* `MAX_ANALYSES` en `ENABLE_SEARCH` (0 = uit). Controleer na de eerste week je werkelijke verbruik.

## Goed om te weten

- **De site is openbaar.** Zet geen klant-, werkgever- of tenantgegevens in de repository. Notities en opvolging blijven in je browser en worden niet gepubliceerd. Wil je de site afschermen, dan is andere hosting nodig (bijvoorbeeld Cloudflare Pages met Access).
- **Opvolging** staat per browser. Gebruik "Back-up downloaden" om over te zetten.
- **06:00** is het geplande tijdstip; GitHub kan later starten.
- **AI-analyses zijn niet door een mens gecontroleerd.** Documentatielinks worden alleen getoond als ze uit de zoekresultaten kwamen; dat bewijst niet dat elke stap klopt. CVE's die niet in het bronmateriaal staan worden verwijderd.
- **Dekking is niet volledig.** Niet elke bron heeft een feed. Bronnen met type `search` worden alleen via de (betaalde) zoekactie benaderd; het Microsoft 365 Message Center is niet gekoppeld.
- **Deduplicatie** werkt op URL, CVE en titelgelijkenis. Hetzelfde incident in het Nederlands en Engels zonder CVE kan dubbel verschijnen.
- **Gebruik van bronnen:** alleen feeds, openbare API's en pagina's die robots.txt toestaat. Controleer zelf de voorwaarden van een bron als je het gebruik wilt uitbreiden.

## Bronnen beheren

`pipeline/sources.json`: voeg een object toe, zet `"enabled": false` of verwijder het. `type`: `rss` (ook autodiscovery), `kev`, `search`, `manual`.

## Lokaal testen

    pip install -r requirements.txt
    python tests/test_pipeline.py                 # zonder internet
    python pipeline/run.py                        # echte run
    python -m http.server -d site 8000            # http://localhost:8000
