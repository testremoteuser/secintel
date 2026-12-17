"""Vier handmatig geschreven startartikelen (stand 17 december 2026). Eenmalig: python pipeline/seed.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import DATA, article_id, dump, load, load_all, save_all

SEEN = "2026-12-16T23:00:00Z"


def src(name, url, title, date, primary=False, type_="media", rel=3):
    return {"name": name, "url": url, "title": title, "published": date + "T12:00:00Z", "primary": primary, "type": type_, "reliability": rel}


def measure(phase, level, name, configure, why, product, where, steps, recommended, verify, license_, side, depends="Geen.", doc=""):
    return {"phase": phase, "level": level, "name": name, "configure": configure, "why": why, "product": product,
            "where": where, "steps": steps, "recommended": recommended, "verify": verify, "license": license_,
            "sideEffects": side, "dependsOn": depends, "docUrl": doc, "verified": bool(doc)}


def rel(score, reason, ms=True, nl=True, eu=True, gov=True):
    return {"score": score, "reason": reason, "microsoft": ms, "nl": nl, "eu": eu, "government": gov}


def article(sources, **kw):
    base = {"id": article_id(sources[0]["url"]), "sources": sources, "firstSeen": SEEN, "analysisType": "handmatig",
            "updates": [], "eventDate": "", "legalStatus": "niet van toepassing", "severity": {}, "cves": [],
            "likelihood": {"kev": False}, "region": "INT"}
    base.update(kw)
    return base


CA_DOC = "https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa"
MATCH_DOC = "https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-existing-tenant"
HEALTH_DOC = "https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-health-sync"
EX_BLOG = "https://techcommunity.microsoft.com/blog/exchange/addressing-the-exchange-server-december-2026-vulnerability-cve-2026-145693/4579588"
EEMS_DOC = "https://learn.microsoft.com/exchange/exchange-emergency-mitigation-service"
APIM_BLOG = "https://techcommunity.microsoft.com/blog/IntegrationsonAzureBlog/rotating-credentials-in-azure-api-management/4575478"

# ------------------------------------------------------------------ Exchange
exchange = article(
    [src("Microsoft Exchange Team", EX_BLOG, "Addressing the Exchange Server December 2026 vulnerability CVE-2026-145693", "2026-12-06", True, "leverancier", 5),
     src("BleepingComputer", "https://www.bleepingcomputer.com/news/security/microsoft-warns-of-exchange-server-zero-day-exploited-in-attacks/", "Microsoft warns of Exchange Server zero-day exploited in attacks", "2026-12-07", False, "media", 4),
     src("F5 Labs", "https://www.f5.com/labs/security-alerts/cve-2026-145693", "CVE-2026-145693 alert (KEV-datum en deadline)", "2026-12-08", False, "leverancier", 4),
     src("SecPod", "https://www.secpod.com/learn/security-research/cve-2026-145693-mitigating-the-actively-exploited-microsoft-exchange-owa-vulnerability", "Mitigating the actively exploited Exchange OWA vulnerability", "2026-12-07", False, "leverancier", 3)],
    title="Actief misbruikt lek in Exchange Server (OWA), nog zonder definitieve patch",
    summary="Aanvallers misbruiken CVE-2026-145693 in Outlook on the web van Exchange Server Subscription Edition. Een speciaal opgemaakte e-mail kan bij openen in OWA code uitvoeren in de browsersessie van de ontvanger. Microsoft heeft een noodmitigatie, maar nog geen definitieve beveiligingsupdate. Exchange Online is niet geraakt. Exchange 2016 en 2019 zijn niet meer ondersteund en gelden volgens Microsoft als blijvend kwetsbaar.",
    categories=["kwetsbaarheden", "microsoft", "aanvallen", "overheid"],
    published="2026-12-06T12:00:00Z", updated="2026-12-10T21:37:00Z", eventDate="2026-12-06",
    cves=["CVE-2026-145693"], severity={"cvss": 9.3, "source": "secundaire bronnen"}, likelihood={"kev": True, "exploitedReported": True},
    priority="Kritiek", priorityReason="Microsoft meldt misbruik, er is nog geen definitieve patch en OWA staat vaak aan internet.",
    relevance=rel(5, "Microsoft-product, actief misbruik en hybride Exchange komt voor bij overheidsorganisaties."),
    impact="Meelezen en versturen van e-mail vanuit de sessie van het slachtoffer.", actionRequired=True,
    analysis={
        "eli5": "Stel je het webmailprogramma voor als een brievenbus met een kijkvenster. Iemand stuurt een brief met een truc erin. Zodra je de brief in dat venster leest, gaat de brief zelf dingen doen alsof jij het bent. Hij kan in je post kijken. Hij kan brieven versturen met jouw naam. Microsoft heeft nu een soort beschermfolie voor het venster. De echte reparatie komt later.",
        "happened": {"what": "Microsoft maakte op 6 december 2026 een lek in Outlook Web Access bekend dat al wordt misbruikt.",
                     "who": "Getroffen: organisaties met eigen (on-premises of hybride) Exchange Server SE. De aanvaller is niet bekendgemaakt.",
                     "when": "Bekendgemaakt op 6 december 2026; sinds wanneer het misbruik loopt is niet gepubliceerd.",
                     "why": "Invoer wordt bij het opbouwen van de webpagina niet goed onschadelijk gemaakt (cross-site scripting).",
                     "how": "De aanvaller stuurt een speciaal gemaakte e-mail. Opent de gebruiker die in OWA en is aan bepaalde interactievoorwaarden voldaan, dan draait JavaScript in de browser.",
                     "technique": "Cross-site scripting via e-mail.", "impact": "Acties uitvoeren als de gebruiker binnen de webmailsessie.",
                     "importance": "Het aanvalspad is gewone e-mail en er is nog geen definitieve patch.",
                     "unknown": ["Wie de aanvallers zijn en hoeveel organisaties geraakt zijn.", "Wanneer de definitieve update komt.", "Welke interactie precies nodig is."],
                     "facts": ["Microsoft: misbruik is gedetecteerd.", "Microsoft: Exchange Online is niet getroffen.", "Microsoft: elke update-stand van Exchange SE is getroffen."],
                     "claims": ["Microsoft: servers die de mitigatie voor CVE-2026-42897 (mei 2026) nog hebben, zijn al beschermd."],
                     "research": ["Meerdere securitybedrijven melden dat de december-update (KB5133455) dit lek niet verhelpt.", "CVSS 9.3 volgens secundaire bronnen; controleer in de Security Update Guide."]},
        "practice": "Een gemeente werkt hybride: de meeste mailboxen staan in Exchange Online, maar een aantal staat nog op een eigen Exchange SE-server met OWA aan internet. Een medewerker met zo'n mailbox opent een nette e-mail in de browser. Daarna kan de aanvaller namens hem mail lezen en versturen, bijvoorbeeld een betaalverzoek aan de financiële afdeling.",
        "technical": {"vector": "E-mail die in OWA wordt geopend.", "components": "Exchange Server SE, Outlook Web Access, de browser van de gebruiker.",
                      "cause": "Onvoldoende neutraliseren van invoer (XSS). De mitigatie voegt via IIS URL Rewrite een Content Security Policy toe aan OWA-antwoorden.",
                      "chain": ["Aanvaller verstuurt geprepareerde e-mail.", "Gebruiker opent deze in OWA.", "Script draait in de browsercontext.", "Script handelt binnen de sessie: lezen, versturen."],
                      "systems": "Exchange SE (alle update-standen); 2016 en 2019 zonder ondersteuning.",
                      "iocs": [], "mitre": [{"id": "T1566", "name": "Phishing (eigen inschatting)"}, {"id": "T1059.007", "name": "JavaScript (eigen inschatting)"}, {"id": "T1114.002", "name": "Remote Email Collection (eigen inschatting)"}],
                      "cves": ["CVE-2026-145693", "CVE-2026-42897"],
                      "detection": ["Er zijn geen officiële IOC's gevonden in de gebruikte bronnen.", "Zoek in IIS- en message tracking-logs naar onverwacht verzonden mail vanuit OWA-sessies.", "Controleer nieuwe inboxregels en doorstuurinstellingen van on-premises mailboxen."],
                      "patches": "Alleen mitigatie M2 (versie M2.1.0). Definitieve update aangekondigd, nog zonder datum."},
        "measures": [
            measure("Preventie", "Noodzakelijk", "Mitigatie via de Emergency Mitigation Service", "EM Service aan en mitigatie M2.1.0 niet geblokkeerd.", "Dit is de snelste bescherming zolang er geen patch is.", "Exchange Server SE",
                    "Exchange Management Shell", ["Controleer dat de server op de update van juni 2026 of nieuwer staat.", "Controleer dat de EM Service actief is (Set-ExchangeServer -Identity <server> -MitigationsEnabled $true als die uit staat).", "Wacht op de eerstvolgende controle van de service en verifieer het resultaat."],
                    "EM Service aan op alle mailboxservers.", "Get-ExchangeServer | Format-List Name,MitigationsApplied en daarnaast Health Checker (https://aka.ms/ExchangeHealthChecker).", "Onderdeel van Exchange Server.",
                    "OWA-agenda afdrukken werkt niet, inline afbeeldingen kunnen wegvallen, gepubliceerde agenda's kunnen fout 500 geven, OWACalendar.Proxy kan 'unhealthy' melden.", "Server op juni 2026-update of nieuwer.", EEMS_DOC),
            measure("Preventie", "Noodzakelijk", "Handmatige mitigatie met EOMT", "Voor servers zonder verbinding met de mitigatiedienst.", "Zonder EM Service gebeurt er niets automatisch.", "Exchange On-premises Mitigation Tool",
                    "Verhoogde Exchange Management Shell", ["Download de nieuwste versie via https://aka.ms/UnifiedEOMT.", "Test het script eerst volgens je wijzigingsproces.", "Voer uit: .\\EOMT.ps1 -CVE \"CVE-2026-145693\""],
                    "Uitvoeren op elke Exchange SE-server (geen Edge in het voorbeeld van Microsoft).", "Health Checker en de Content Security Policy-header op /owa/.", "Gratis script van Microsoft.",
                    "Zelfde bekende problemen als hierboven. Internet Explorer en Edge in IE-modus worden niet beschermd.", "Alleen nodig als de EM Service niet kan werken.", EX_BLOG),
            measure("Preventie", "Sterk aanbevolen", "OWA niet onnodig aan internet", "Externe toegang tot OWA beperken tot waar het nodig is.", "Kleiner aanvalsoppervlak.", "Firewall, reverse proxy of VPN (buiten Exchange)",
                    "Eigen netwerkcomponenten", ["Breng in kaart wie externe OWA echt gebruikt.", "Beperk of verwijder externe publicatie via het wijzigingsproces.", "Plan migratie van resterende mailboxen."],
                    "Alleen publiceren met aantoonbare noodzaak.", "Test van buitenaf of /owa nog bereikbaar is.", "Afhankelijk van het netwerkproduct.", "Gebruikers verliezen mogelijk webmail van buiten."),
            measure("Detectie", "Sterk aanbevolen", "Misbruik van mailboxen nazoeken", "Onverwachte verzonden mail, inboxregels en doorsturen controleren.", "Mitigeren zegt niets over wat al gebeurd is.", "Exchange Management Shell, SIEM",
                    "Logbestanden en mailboxinstellingen", ["Bepaal de periode vanaf vóór 6 december 2026.", "Controleer inboxregels en doorstuuradressen.", "Vraag gebruikers naar vreemde verzonden berichten."],
                    "Gericht onderzoek voor mailboxen met extern OWA-gebruik.", "Bevindingen vastgelegd, ook als er niets is gevonden.", "Geen extra licentie voor de basiscontrole.", "Kost tijd; let op privacy bij inzien van mail.", "Logging moet aanstaan en lang genoeg bewaard zijn."),
            measure("Respons", "Noodzakelijk", "Bij verdenking: account en sessie veiligstellen", "Wachtwoord resetten, sessies beëindigen, regels verwijderen, logs bewaren.", "Stopt lopend misbruik.", "Active Directory, Exchange, Entra ID (hybride)",
                    "Volgens het incidentresponsplan", ["Bewaar eerst logs en kopie van de verdachte e-mail.", "Reset het wachtwoord en trek sessies in.", "Verwijder onbekende regels en doorsturingen.", "Meld bij de CISO; beoordeel met de FG of het een datalek is (AVG: melden binnen 72 uur)."],
                    "Incident Response Team leidt.", "Geen nieuwe verdachte activiteit na de ingreep.", "Geen.", "Gebruiker moet opnieuw aanmelden."),
            measure("Herstel", "Noodzakelijk", "Definitieve update installeren en mitigatie opruimen", "De komende Exchange SE-update installeren en daarna Microsofts instructie over M2 volgen.", "Een mitigatie is tijdelijk.", "Exchange Server SE",
                    "Exchange Team Blog en Windows-/Exchange-updateproces", ["Volg de Exchange Team Blog.", "Test en installeer de update.", "Verwijder of blokkeer M2 alleen als Microsoft dat aangeeft."],
                    "Binnen de patchtermijn voor kritieke lekken.", "Buildnummer controleren met Health Checker.", "Onderhoudsrecht op Exchange SE.", "Onderhoudsvenster nodig.", "Mitigatie blijft actief tot de update staat.", EX_BLOG)],
        "role": {"outcome": "Direct actie ondernemen", "reason": "Actief misbruik zonder definitieve patch.",
                 "actions": ["Inventariseer of er nog een Exchange Server draait, ook een 'alleen beheer'-server in een hybride opstelling.", "Controleer versie, build en of OWA bereikbaar is.", "Controleer of mitigatie M2.1.0 is toegepast.", "Leg risico en status vast.", "Bespreek met de beheerder en CISO, zeker bij Exchange 2016/2019.", "Controleer na de definitieve update opnieuw."],
                 "ownRole": "Inventariseren, controleren, adviseren en na akkoord de mitigatie toepassen.",
                 "escalate": [{"to": "CISO", "what": "Risicobesluit over niet-ondersteunde servers en externe OWA."}, {"to": "Incident Response Team", "what": "Elke aanwijzing van misbruik."}, {"to": "Functionaris Gegevensbescherming", "what": "Beoordeling meldplicht bij meegelezen mail."}]},
        "learning": [{"topic": "Cross-site scripting en Content Security Policy", "detail": "Waarom een CSP-header script kan blokkeren.", "url": ""},
                     {"topic": "Exchange Emergency Mitigation Service", "detail": "Hoe automatische mitigaties werken.", "url": EEMS_DOC}],
        "docs": [{"url": EEMS_DOC, "title": "Exchange Emergency Mitigation Service (Microsoft Learn)"}]})

# ------------------------------------------------------------------ Entra Connect
entra = article(
    [src("iTnews", "https://www.itnews.com.au/news/microsoft-fixes-by-design-entra-connect-syncjacking-flaw-from-2022-630996", "Microsoft fixes 'by design' Entra Connect SyncJacking flaw from 2022", "2026-12-09"),
     src("Start With Identity", "https://startwithidentity.com/blog/2026-12-08-microsoft-patches-entra-connect-syncjacking-flaw-that-turned-on-premises-write-access-into-cloud-admin/", "Microsoft patches Entra Connect Syncjacking flaw", "2026-12-08"),
     src("Windows Report", "https://windowsreport.com/microsoft-fixed-1541-vulnerabilities-and-four-zero-days-with-december-2026-patch-tuesday-updates/", "December 2026 Patch Tuesday", "2026-12-09"),
     src("Microsoft Learn", MATCH_DOC, "Microsoft Entra Connect: when you have an existing tenant", "2026-12-08", True, "documentatie", 5)],
    title="Syncjacking (CVE-2026-20961): van rechten in Active Directory naar beheerder in Entra ID",
    summary="Via Entra Connect kon iemand met bepaalde rechten in het lokale Active Directory een eigen account koppelen aan een bevoorrecht cloudaccount. Microsoft blokkeert sinds 8 december 2026 zo'n hard match bij accounts met een toegewezen of 'eligible' Entra-rol en bij al gekoppelde accounts. Het lek was vooraf publiek bekend; misbruik is niet gemeld. Controleer op InvalidHardMatch-fouten en sluit matching die je niet nodig hebt.",
    categories=["kwetsbaarheden", "microsoft", "entra", "overheid"],
    published="2026-12-08T18:00:00Z", updated="2026-12-09T12:00:00Z", eventDate="2026-12-08",
    cves=["CVE-2026-20961"], severity={"cvss": 7.2, "source": "secundaire bronnen (Microsoft: Important)"},
    priority="Hoog", priorityReason="Publiek bekende route naar tenantbeheer in hybride omgevingen; CVSS 7.2 en geen bekend misbruik, dus niet Kritiek.",
    relevance=rel(5, "Raakt direct Entra ID en hybride identiteit, veel gebruikt bij gemeenten."),
    impact="Overname van een bevoorrecht cloudaccount.", actionRequired=True,
    analysis={
        "eli5": "Stel dat je kantoor twee sleutelboeken heeft: een oud boek in de kelder en een nieuw boek in de cloud. Een postbode zet de namen uit het oude boek over in het nieuwe. Iemand die in het oude boek mag schrijven, kon doen alsof hij de directeur was. Dan kreeg hij de sleutel van de directeur. Nu kijkt de postbode eerst: heeft deze persoon een belangrijke sleutel? Dan zet hij niets over.",
        "happened": {"what": "Microsoft gaf een CVE uit voor de aanvalstechniek 'Syncjacking' en beperkte hard matching in Entra ID.",
                     "who": "Organisaties die identiteiten synchroniseren met Entra Connect Sync of Cloud Sync. Onderzoeker Tomer Nahum (Semperis) meldde de techniek.",
                     "when": "Gemeld in oktober 2022; verholpen op 8 december 2026.",
                     "why": "Microsoft beschouwde het gedrag eerst als bedoeld ('by design').",
                     "how": "De aanvaller past een niet-gesynchroniseerd AD-account aan en verwijdert een gesynchroniseerd account, waarna hard matching het eigen account aan het cloudaccount koppelt.",
                     "technique": "Misbruik van hard matching (sourceAnchor / ImmutableId).", "impact": "Van schrijfrechten on-premises naar beheerrechten in de tenant.",
                     "importance": "Een gecompromitteerd AD kan zo de cloud meenemen.",
                     "unknown": ["Of de techniek ergens ongemerkt is gebruikt.", "Of een specifieke Entra Connect-versie nodig is; bronnen noemen geen vaste build."],
                     "facts": ["Entra ID blokkeert hard match bij accounts met toegewezen of eligible rol en bij al gekoppelde accounts.", "Geen misbruik gemeld."],
                     "claims": ["Microsoft: klantactie nodig; let op InvalidHardMatch-fouten."],
                     "research": ["Semperis: de eerdere hardeningadviezen hielden de aanval niet tegen.", "Semperis noemt MFA voor alle gesynchroniseerde gebruikers de sterkste extra maatregel."]},
        "practice": "Een servicedeskmedewerker bij een organisatie mag in AD gebruikers aanmaken en verwijderen. Zijn account wordt gephisht. De aanvaller gebruikt die rechten om via de synchronisatie bij een beheerder in Entra ID uit te komen, zonder ooit diens wachtwoord te kennen.",
        "technical": {"vector": "Rechten om gebruikersobjecten in AD te wijzigen en te verwijderen.", "components": "Active Directory, Entra Connect Sync / Cloud Sync, Entra ID.",
                      "cause": "Onvoldoende autorisatiecontrole bij het koppelen van objecten via de sourceAnchor (CWE-863).",
                      "chain": ["Toegang tot AD-account met delegatie.", "Gesynchroniseerd account verwijderen.", "Ander account voorzien van de juiste sourceAnchor.", "Synchronisatie koppelt dit aan het cloudaccount."],
                      "systems": "Hybride tenants met synchronisatie.", "iocs": [],
                      "mitre": [{"id": "T1078.004", "name": "Cloud Accounts (eigen inschatting)"}, {"id": "T1098", "name": "Account Manipulation (eigen inschatting)"}],
                      "cves": ["CVE-2026-20961"],
                      "detection": ["InvalidHardMatch in Connect Health kan een poging zijn, maar ook gewoon beheerwerk.", "Let op wijzigingen van ms-DS-ConsistencyGuid door andere accounts dan het synchronisatieaccount.", "Volg verwijderingen van gesynchroniseerde accounts."],
                      "patches": "Blokkade zit in de Entra ID-dienst. Houd Entra Connect daarnaast actueel."},
        "measures": [
            measure("Preventie", "Noodzakelijk", "Beheerrollen alleen op cloud-only accounts", "Geen gesynchroniseerde accounts in Entra-rollen.", "Dan leidt een AD-compromittering niet direct tot tenantbeheer.", "Entra ID (en PIM)",
                    "Microsoft Entra-beheercentrum", ["Exporteer alle actieve en eligible roltoewijzingen.", "Markeer accounts die uit AD komen.", "Maak cloud-only beheeraccounts en trek rollen van gesynchroniseerde accounts in.", "Laat noodaccounts buiten beschouwing van wijzigingen tot ze getest zijn."],
                    "Cloud-only beheerders, rollen eligible via PIM.", "Geen rolhouder heeft on-premises synchronisatie.", "Roltoewijzing gratis; PIM vereist Entra ID P2 of ID Governance.", "Beheerders krijgen een tweede account.", doc=MATCH_DOC),
            measure("Preventie", "Sterk aanbevolen", "Hard match en soft match blokkeren", "Tenantfuncties BlockCloudObjectTakeoverThroughHardMatchEnabled en BlockSoftMatchEnabled.", "Sluit overname van bestaande cloudobjecten als je die koppeling niet meer nodig hebt.", "Microsoft Graph PowerShell",
                    "PowerShell", ["Connect-MgGraph -Scopes \"OnPremDirectorySynchronization.ReadWrite.All\"", "$OnPremSync = Get-MgDirectoryOnPremiseSynchronization", "$OnPremSync.Features.BlockCloudObjectTakeoverThroughHardMatchEnabled = $true", "$OnPremSync.Features.BlockSoftMatchEnabled = $true", "Update-MgDirectoryOnPremiseSynchronization -OnPremisesDirectorySynchronizationId $OnPremSync.Id -Features $OnPremSync.Features"],
                    "Beide aan nadat de initiële koppeling klaar is.", "Get-MgDirectoryOnPremiseSynchronization en de Features controleren.", "Geen aparte licentie genoemd.",
                    "Geldt voor alle objecten: migraties, herstel en overnemen van bestaande cloudaccounts werken dan niet tot je het tijdelijk uitzet.", "Overleg met de eigenaar van de synchronisatie.", MATCH_DOC),
            measure("Preventie", "Sterk aanbevolen", "Phishing-resistente MFA voor beheerders", "Conditional Access met authentication strength.", "Beperkt misbruik van gestolen beheeraccounts.", "Entra Conditional Access",
                    "Microsoft Entra-beheercentrum > Entra ID > Conditional Access > Policies", ["Laat beheerders eerst een FIDO2-sleutel, passkey of certificaat registreren.", "New policy.", "Users: Include > Directory roles; Exclude: noodaccounts.", "Target resources: All resources.", "Grant: Require authentication strength > Phishing-resistant MFA strength.", "Zet op Report-only, beoordeel, daarna On."],
                    "Minimaal de 14 rollen uit de Microsoft-handleiding.", "Aanmeldlogboek en policy impact in report-only.", "Conditional Access vereist Entra ID P1.", "Beheerders zonder geregistreerde methode worden buitengesloten.", "Geteste noodaccounts.", CA_DOC),
            measure("Preventie", "Aanvullend", "AD-delegaties en synchronisatieserver als Tier 0", "Beperk wie gesynchroniseerde accounts mag wijzigen en verwijderen.", "Dat recht is het startpunt van de aanval.", "Active Directory",
                    "AD-beheer (delegatie op OU's)", ["Inventariseer gedelegeerde rechten.", "Verwijder overbodige delegaties.", "Behandel de Entra Connect-server als domeincontroller."],
                    "Least privilege.", "Periodieke controle van ACL's.", "Geen.", "Servicedeskprocessen kunnen aanpassing nodig hebben."),
            measure("Detectie", "Noodzakelijk", "InvalidHardMatch-fouten controleren", "Sync-foutrapport in Connect Health.", "Microsoft vraagt klanten dit te volgen.", "Entra Connect Health",
                    "https://aka.ms/aadconnecthealth > Sync services > kies de service", ["Open het foutrapport.", "Zoek InvalidHardMatch.", "Controleer per geval welk AD-object hoort bij het cloudaccount.", "Verwijder nooit zomaar de rol om de fout weg te krijgen; dat is precies wat een aanvaller wil."],
                    "Dagelijks in de eerste weken.", "Geen onverklaarde fouten.", "Vereist de Connect Health-agent; licentie staat niet op de documentatiepagina, controleer dit.", "Rapport loopt tot 30 minuten achter.", "Health-agent geïnstalleerd.", HEALTH_DOC),
            measure("Respons", "Noodzakelijk", "Bij verdachte koppeling", "Synchronisatie van het object stoppen en beide accounts onderzoeken.", "Voorkomt verdere overname.", "Entra ID, Active Directory",
                    "Volgens het incidentresponsplan", ["Bewaar audit- en aanmeldlogs.", "Blokkeer het verdachte account en trek sessies in.", "Controleer rollen, MFA-methoden en app-registraties.", "Schakel het Incident Response Team in."],
                    "Niet zelfstandig herstellen.", "Alle wijzigingen verklaard.", "Geen.", "Account tijdelijk niet bruikbaar."),
            measure("Herstel", "Sterk aanbevolen", "Koppeling en rechten herstellen", "Juiste sourceAnchor, schone rollen en nieuwe authenticatiemethoden.", "Voorkomt achterblijvende toegang.", "Entra ID, AD",
                    "Microsoft Learn: troubleshooting van synchronisatiefouten", ["Herstel het juiste AD-object.", "Vervang wachtwoord en MFA-methoden.", "Herstel rollen pas na controle."],
                    "Vier-ogencontrole.", "Nieuwe synchronisatie zonder fouten.", "Geen.", "Tijdrovend.")],
        "role": {"outcome": "Onderzoeken binnen de tenant", "reason": "De blokkade is actief, maar foutmeldingen en oude ontwerpkeuzes (gesynchroniseerde beheerders) blijven je eigen verantwoordelijkheid.",
                 "actions": ["Controleer of de organisatie synchroniseert.", "Lijst gesynchroniseerde accounts met rollen op.", "Controleer InvalidHardMatch-fouten.", "Bekijk of matching geblokkeerd kan worden.", "Controleer delegaties in AD.", "Documenteer risico's en bespreek ze.", "Controleer na wijziging de synchronisatie."],
                 "ownRole": "Analyseren, adviseren en na goedkeuring configureren.",
                 "escalate": [{"to": "Security Architect", "what": "Scheiding tussen on-premises en cloudbeheer."}, {"to": "IT-management", "what": "Aanpassing van beheerprocessen."}, {"to": "Incident Response Team", "what": "Onverklaarbare koppelpogingen."}]},
        "learning": [{"topic": "Hard match en soft match", "detail": "Hoe Entra ID objecten koppelt. Past bij SC-300-onderwerpen.", "url": MATCH_DOC},
                     {"topic": "Phishing-resistente authenticatie", "detail": "Authentication strengths in Conditional Access.", "url": CA_DOC}],
        "docs": [{"url": MATCH_DOC, "title": "Hard match blokkeren (Microsoft Learn)"}, {"url": CA_DOC, "title": "Phishing-resistente MFA voor beheerders"}, {"url": HEALTH_DOC, "title": "Entra Connect Health voor sync"}]})

# ------------------------------------------------------------------ APIM
apim = article(
    [src("Microsoft (Azure Integration Services)", APIM_BLOG, "Rotating credentials in Azure API Management", "2026-11-21", True, "leverancier", 5),
     src("Cyber Security Agency Singapore", "https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-178/", "Active exploitation of Azure API Management and Exchange", "2026-12-09", True, "CERT", 5),
     src("Threat Defence", "https://threatdefence.com/article/azure-api-management-cve-2026-139934-secret-rotation-hunting", "CVE-2026-139934: rotation and hunting", "2026-12-04"),
     src("Hive Security", "https://hivesecurity.gitlab.io/blog/azure-apim-cve-2026-139934-secrets-rotation/", "Azure APIM's secrets outlive the patch", "2026-12-05")],
    title="Azure API Management: lek in Classic-lagen misbruikt, geheimen zelf vervangen",
    summary="CVE-2026-139934 gaf aanvallers toegang tot beheerfuncties van Azure API Management Classic, waaronder opgeslagen geheimen. Microsoft heeft het platform op 19 november 2026 gerepareerd, maar gestolen sleutels blijven geldig tot je ze vervangt. De v2- en Consumption-lagen zijn volgens de bronnen niet getroffen. Het misbruik wordt in verband gebracht met aanvallen op Noorse energiebedrijven.",
    categories=["kwetsbaarheden", "microsoft", "azure", "aanvallen"],
    published="2026-12-03T12:00:00Z", updated="2026-12-09T12:00:00Z", eventDate="2026-11-18",
    cves=["CVE-2026-139934"], severity={"cvss": 9.8, "source": "secundaire bronnen (MSRC geciteerd)"}, likelihood={"kev": True, "exploitedReported": True},
    priority="Kritiek", priorityReason="Actief misbruikt en de schade loopt door zolang geheimen niet zijn vervangen. Alleen van toepassing als je de Classic-lagen gebruikt.",
    relevance=rel(4, "Azure-beveiliging en secrets management; alleen relevant bij gebruik van API Management."),
    impact="Diefstal van API-sleutels, client secrets en backendwachtwoorden.", actionRequired=True,
    analysis={
        "eli5": "Stel dat een receptie alle sleutels van het gebouw in een kastje bewaart. Door een fout kon een vreemde bij het kastje. De fout is nu gerepareerd. Maar de vreemde heeft misschien sleutels nagemaakt. Daarom moet je nieuwe sloten plaatsen.",
        "happened": {"what": "Een autorisatiefout in API Management Classic is misbruikt om beheeracties uit te voeren.",
                     "who": "Klanten met Classic Developer, Basic, Standard of Premium. Equinor en Skagerak Energi worden genoemd.",
                     "when": "Ontdekt 18 november, verholpen 19 november, CVE gepubliceerd 3 december, in CISA KEV 4 december 2026.",
                     "why": "Onjuiste autorisatiecontrole (CWE-863).", "how": "Via speciaal gemaakte netwerkverzoeken.",
                     "technique": "Misbruik van een beheerinterface om geheimen te lezen.", "impact": "Geheimen kunnen zijn ingezien.",
                     "importance": "Een platformpatch trekt gestolen geheimen niet in.",
                     "unknown": ["Hoeveel klanten geraakt zijn.", "Wie erachter zit.", "Sinds wanneer het misbruik liep."],
                     "facts": ["Microsoft heeft de dienst zelf gerepareerd; er is geen klantpatch."],
                     "claims": ["Equinor: aanval gestopt, geen teken van datadiefstal gevonden."],
                     "research": ["De Noorse veiligheidsdienst NSM adviseert aan te nemen dat geheimen zijn gecompromitteerd en alles te roteren."]},
        "practice": "Een organisatie ontsluit een zaaksysteem via API Management. In 'Named values' staat het wachtwoord van de backend, en er is een OpenID Connect-client secret voor het ontwikkelaarsportaal. Wie die leest, kan rechtstreeks bij de backend aankloppen.",
        "technical": {"vector": "Netwerkverzoeken naar de dienst.", "components": "API Management Classic, Named values, backends, abonnementssleutels, OAuth/OIDC-providers, Key Vault-verwijzingen.",
                      "cause": "CWE-863, onjuiste autorisatie.", "chain": ["Toegang tot beheeracties.", "Geheimen opvragen.", "Geheimen gebruiken tegen API's of backends."],
                      "systems": "Classic-lagen; v2 en Consumption niet.", "iocs": [], "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application (eigen inschatting)"}, {"id": "T1552", "name": "Unsecured Credentials (eigen inschatting)"}],
                      "cves": ["CVE-2026-139934"],
                      "detection": ["Controleer in Azure Service Health de melding (bronnen noemen tracking-ID MZK9-GH0).", "Zoek in de Activity Log naar listSecrets- en listValue-acties van onbekende adressen.", "Let op: rechtstreekse aanroepen van de oude beheer-API staan niet in de Activity Log."],
                      "patches": "Door Microsoft aan de dienstkant toegepast op 19 november 2026."},
        "measures": [
            measure("Respons", "Noodzakelijk", "Alle geheimen inventariseren en roteren", "Named values, backendgegevens, client secrets, abonnementssleutels en Key Vault-geheimen waarnaar APIM verwijst.", "Gestolen geheimen blijven anders werken.", "Azure API Management, Key Vault, Entra ID",
                    "Azure-portal > API Management services > APIs > Subscriptions / Named values / Backends; Entra ID: App registrations > Certificates & secrets", ["Maak eerst de nieuwe waarde bij de uitgever.", "Werk API Management bij.", "Test de API's.", "Trek de oude waarde in.", "Gebruik bij abonnementssleutels de secundaire sleutel om zonder uitval te wisselen."],
                    "Begin met de geheimen met de grootste reikwijdte.", "Oude sleutel moet 401 of 403 geven.", "Geen extra licentie.", "Afnemers van API's moeten nieuwe sleutels krijgen.", "Lijst van afnemers per sleutel.", APIM_BLOG),
            measure("Detectie", "Noodzakelijk", "Gebruik van geheimen nazoeken", "Activity Log, gatewaylogs en aanmeldingen van service principals.", "Vaststellen of er misbruik is geweest.", "Azure Monitor, Microsoft Sentinel",
                    "Azure-portal > Activity log", ["Kies de periode vanaf ruim vóór 18 november 2026.", "Filter op listSecrets en listValue.", "Vergelijk bron-IP's van API-gebruik met het verleden."],
                    "Logs veiligstellen voordat de bewaartermijn verloopt.", "Elke geheimopvraag is verklaard.", "Sentinel en logopslag kosten per volume.", "Geen."),
            measure("Preventie", "Sterk aanbevolen", "Managed identities en Key Vault", "Vervang sleutels en connection strings door managed identities waar dat kan.", "Wat niet is opgeslagen, kan niet worden gestolen.", "API Management, Key Vault",
                    "Azure-portal > de API Management-instantie", ["Bepaal welke backends Entra-authenticatie ondersteunen.", "Schakel een managed identity in en geef minimale rechten.", "Verwijder het oude geheim."],
                    "Managed identity als standaard.", "Geen statische geheimen meer in Named values.", "Geen extra licentie.", "Aanpassing van backends en policies.", "Rotatie eerst uitvoeren.", APIM_BLOG),
            measure("Herstel", "Sterk aanbevolen", "Configuratie controleren op achtergebleven toegang", "Onbekende abonnementen, gebruikers, policies en backends zoeken.", "Een aanvaller kan iets hebben toegevoegd.", "API Management",
                    "Azure-portal en infrastructure-as-code", ["Vergelijk met de bekende configuratie.", "Verwijder wat niet verklaard kan worden.", "Leg vast en overweeg migratie naar v2."],
                    "Vergelijken met versiebeheer.", "Configuratie gelijk aan de goedgekeurde versie.", "v2-lagen hebben eigen prijzen.", "Migratie vraagt testen.", doc=APIM_BLOG)],
        "role": {"outcome": "Onderzoeken binnen de tenant", "reason": "Eerst vaststellen of de organisatie API Management Classic gebruikt; zo ja, dan is rotatie urgent.",
                 "actions": ["Zoek API Management-instanties in alle abonnementen (az apim list).", "Bepaal de laag.", "Controleer Service Health.", "Roteer en onderzoek bij Classic.", "Documenteer en meld aan de CISO.", "Controleer dat oude sleutels niet meer werken."],
                 "ownRole": "Inventarisatie, logonderzoek en advies; rotatie samen met de API-eigenaren.",
                 "escalate": [{"to": "CISO", "what": "Als geheimen gebruikt kunnen zijn."}, {"to": "Privacy Officer / FG", "what": "Als achterliggende systemen persoonsgegevens bevatten."}]},
        "learning": [{"topic": "Secrets management in Azure", "detail": "Named values, Key Vault en managed identities. Past bij AZ-500-onderwerpen.", "url": APIM_BLOG}],
        "docs": [{"url": APIM_BLOG, "title": "Rotating credentials in Azure API Management"}]})

# ------------------------------------------------------------------ Cyberbeveiligingswet
BIO = "https://www.bio-overheid.nl/nieuws/eerste-kamer-stemt-in-met-cyberbeveiligingswet/"
cbw = article(
    [src("BIO-overheid", BIO, "Eerste Kamer stemt in met Cyberbeveiligingswet", "2026-07-08", True, "officieel", 5),
     src("NCSC-NL", "https://www.ncsc.nl/nieuws/de-cyberbeveiligingswet-in-laatste-fase-van-vaststelling", "De Cyberbeveiligingswet in laatste fase van vaststelling", "2026-07-01", True, "CERT", 5),
     src("ICT&health", "https://www.icthealth.nl/nieuws/eerste-kamer-stemt-in-met-nieuwe-wetten-voor-digitale-weerbaarheid", "Eerste Kamer stemt in met nieuwe wetten", "2026-07-08")],
    title="Dossier: de Cyberbeveiligingswet (NIS2) geldt sinds 15 augustus 2026",
    summary="De Cyberbeveiligingswet is op 7 juli 2026 aangenomen en geldt sinds 15 augustus 2026. Zij zet de Europese NIS2-richtlijn om en vervangt de Wbni. Organisaties die eronder vallen hebben een zorgplicht, registratieplicht en meldplicht, en bestuurders dragen verantwoordelijkheid. Voor overheden is de BIO2 de invulling van de zorgplicht.",
    categories=["wet-nl", "wet-eu", "overheid"], region="NL", legalStatus="in werking",
    published="2026-07-08T12:00:00Z", updated="2026-08-15T00:00:00Z", eventDate="2026-08-15",
    priority="Hoog", priorityReason="Wettelijke verplichtingen die nu al gelden voor veel overheidsorganisaties.",
    relevance=rel(5, "Bepaalt het werk voor gemeentelijke en overheidsklanten.", ms=False),
    impact="Toezicht, meldplicht en bestuurlijke verantwoordelijkheid.", actionRequired=True,
    analysis={
        "eli5": "Stel dat er een nieuwe regel komt voor belangrijke gebouwen: je moet goede sloten hebben, je inschrijven in een register en snel bellen als er is ingebroken. De baas van het gebouw moet weten hoe het zit. Die regel geldt nu ook voor computers van belangrijke organisaties.",
        "happened": {"what": "Nederland heeft NIS2 omgezet in de Cyberbeveiligingswet.", "who": "Ruim 8.000 organisaties, waaronder veel overheden.",
                     "when": "Aangenomen 7 juli 2026, in werking 15 augustus 2026.", "why": "Europese plicht om digitale weerbaarheid te vergroten.",
                     "how": "Via zorgplicht, registratie, meldplicht en toezicht.", "technique": "Niet van toepassing.", "impact": "Aantoonbare beveiliging wordt wettelijk verplicht.",
                     "importance": "Klanten vragen om gap-analyses en bewijs.", "unknown": ["Hoe streng en wanneer toezichthouders gaan handhaven."],
                     "facts": ["Gelijktijdig trad de Wet weerbaarheid kritieke entiteiten in werking.", "De BIO2 krijgt via de Cyberbeveiligingsregeling sector Overheid een wettelijke basis."], "claims": [], "research": []},
        "practice": "Een gemeente gebruikt Microsoft 365. Een account van een medewerker wordt overgenomen en er is toegang tot inwonergegevens. De gemeente moet beoordelen of dit een significant incident is (Cbw) én een datalek (AVG). Dat zijn twee aparte meldingen met eigen termijnen.",
        "technical": {"vector": "Niet van toepassing.", "components": "Organisatie, leveranciersketen, netwerk- en informatiesystemen.", "cause": "Niet van toepassing.", "chain": [], "systems": "Alle systemen die de dienstverlening ondersteunen.", "iocs": [], "mitre": [], "cves": [],
                      "detection": ["Zonder werkende monitoring haal je de meldtermijnen niet. NIS2 kent een vroege waarschuwing binnen 24 uur, een melding binnen 72 uur en een eindverslag na een maand."], "patches": "Niet van toepassing."},
        "measures": [
            measure("Preventie", "Noodzakelijk", "Vaststellen of en hoe de organisatie onder de wet valt en registreren", "Toepasselijkheid en registratie.", "Registratie is een van de eerste verplichtingen.", "Proces; NCSC-portaal", "https://mijn.ncsc.nl",
                    ["Bepaal sector en omvang.", "Controleer of de registratie is gedaan.", "Wijs een eigenaar aan."], "Vastgelegd besluit.", "Bevestiging van registratie.", "Geen.", "Geen.", doc=BIO),
            measure("Preventie", "Noodzakelijk", "Risicoanalyse en BIO2-gap-analyse", "Bestaande maatregelen toetsen aan de BIO2.", "Invulling van de zorgplicht.", "Proces; Microsoft Purview Compliance Manager kan ondersteunen", "Niet geverifieerd - zie documentatie",
                    ["Doe een baselinetoets.", "Leg maatregelen en bewijs vast.", "Maak een verbeterplan met risico-eigenaren."], "Jaarlijks herhalen.", "Vastgesteld plan met eigenaren en data.", "Afhankelijk van gebruikte tooling.", "Vraagt tijd van lijnmanagement.", doc=BIO),
            measure("Detectie", "Noodzakelijk", "Logging en detectie op orde voor de meldtermijnen", "Audit- en aanmeldlogs centraal, met opvolging buiten kantoortijd.", "Binnen 24 uur kunnen waarschuwen.", "Microsoft Sentinel, Defender XDR, Purview Audit", "Defender- en Azure-portal",
                    ["Bepaal welke bronnen verplicht gelogd worden.", "Controleer bewaartermijnen.", "Test of een melding echt bij iemand aankomt."], "Met vaste piketregeling.", "Oefening met een gesimuleerd incident.", "Verschilt per product en bewaartermijn.", "Extra kosten en meer alerts."),
            measure("Respons", "Noodzakelijk", "Meldprocedure voor Cbw en AVG naast elkaar", "Wie beslist, wie meldt, binnen welke termijn.", "Dubbele meldplicht gaat anders mis.", "Proces", "Incidentresponsplan",
                    ["Leg criteria voor significant incident vast.", "Neem contactgegevens op.", "Oefen minstens jaarlijks."], "Met FG en CISO.", "Oefenverslag.", "Geen.", "Geen."),
            measure("Herstel", "Sterk aanbevolen", "Herstel testen en leveranciers meenemen", "Back-uptests en eisen aan leveranciers.", "Continuïteit en ketenbeheer horen bij de zorgplicht.", "Back-upoplossing; contractmanagement", "Niet van toepassing",
                    ["Test herstel van kritieke processen.", "Controleer meldafspraken met leveranciers."], "Vaste testkalender.", "Gemeten hersteltijd.", "Afhankelijk van product.", "Capaciteit nodig.")],
        "role": {"outcome": "Advies uitbrengen", "reason": "Als consultant vertaal je de verplichtingen naar technische maatregelen; juridische duiding ligt bij anderen.",
                 "actions": ["Vraag na of de klant of organisatie is geregistreerd.", "Koppel BIO2-maatregelen aan Microsoft-instellingen.", "Controleer logging en incidentproces.", "Rapporteer gaten met prioriteit.", "Controleer na implementatie met bewijs."],
                 "ownRole": "Technische gap-analyse en implementatie.",
                 "escalate": [{"to": "CISO", "what": "Zorgplicht, risicoacceptatie en meldbesluiten."}, {"to": "Bestuur / IT-management", "what": "Verantwoordelijkheid en training van bestuurders."}, {"to": "Privacy Officer / FG", "what": "Samenloop met de AVG."}]},
        "learning": [{"topic": "NIS2, Cbw en BIO2", "detail": "Ken het verschil tussen richtlijn, wet en normenkader. Past bij SC-100-onderwerpen.", "url": BIO}],
        "docs": [{"url": BIO, "title": "BIO-overheid over de Cbw"}]})

if __name__ == "__main__":
    existing = load_all()
    ids = {a["id"] for a in existing}
    save_all(existing + [a for a in (exchange, entra, apim, cbw) if a["id"] not in ids])
    sources = load(Path(__file__).parent / "sources.json", [])
    dump(DATA / "sources.json", sources)
    if not (DATA / "status.json").exists():
        dump(DATA / "status.json", {"lastRun": None, "lastSuccess": None, "ok": 0, "failed": 0, "new": 0, "aiEnabled": False, "errors": [], "sources": []})
    print("startartikelen geschreven")
