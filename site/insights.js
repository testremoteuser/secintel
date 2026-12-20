"use strict";
// Verbanden en uitleg voor management. Deelt $, esc, articles en hulpfuncties met app.js.

const THEMES = [
  { key: "toegang", name: "Wie mag naar binnen", plain: "Accounts en rechten. Wie een account overneemt, hoeft niet in te breken.", lesson: "Bescherm vooral de accounts met de meeste macht.", say: "Onze voordeur is tegenwoordig een inlogscherm.", re: /entra|active directory|identit|mfa\b|account|oauth|phish|inlog|credential/i },
  { key: "internet", name: "Bereikbaar vanaf internet", plain: "Systemen die iedereen kan aanraken, ook een aanvaller.", lesson: "Weet wat er aan internet staat en haal weg wat niet nodig is.", say: "Wat van buiten bereikbaar is, wordt van buiten aangevallen.", re: /exchange server|owa\b|api management|firewall|vpn|gateway|internet.facing|netscaler|fortinet|fortigate/i },
  { key: "misbruik", name: "Nu al misbruikt", plain: "Aanvallers gebruiken dit al. Wachten op de gewone updateronde is te laat.", lesson: "Spreek vooraf af wie buiten de planning om mag ingrijpen.", say: "Dit is geen theoretisch risico: het gebeurt al.", re: /actively exploited|actief misbruik|misbruikt|zero.?day|in the wild/i },
  { key: "geheimen", name: "Sleutels en wachtwoorden", plain: "Opgeslagen geheimen blijven werken, ook nadat het lek is gedicht.", lesson: "Een patch is niet genoeg: vervang wat gelezen kan zijn.", say: "Na een gestolen sleutelbos vervang je ook de sloten.", re: /secret|geheim|sleutel|token|api.key|wachtwoord|password/i },
  { key: "email", name: "E-mail als ingang", plain: "Een bericht in de inbox is de start van de aanval.", lesson: "Techniek en alerte medewerkers zijn allebei nodig.", say: "Eén e-mail kan genoeg zijn.", re: /e-?mail|phish|outlook|owa\b|exchange/i },
  { key: "leverancier", name: "Cloud en leveranciers", plain: "Je vertrouwt op een dienst van een ander. Een deel van de verantwoordelijkheid blijft van jou.", lesson: "Leg vast wat de leverancier doet en wat jij zelf moet doen.", say: "Uitbesteden kan, maar het risico blijft van ons.", re: /azure|cloud|supply.chain|leverancier|saas|keten/i },
  { key: "plicht", name: "Wettelijke plicht", plain: "Wat organisaties aantoonbaar moeten regelen en melden.", lesson: "Elk incident is ook een vraag: kunnen we laten zien dat we dit geregeld hadden?", say: "Dit is niet alleen techniek, bestuurders zijn hier verantwoordelijk voor.", re: /cyberbeveiligingswet|nis ?2|avg\b|gdpr|dora\b|bio2?\b|meldplicht|zorgplicht|cyber resilience|ai act/i },
];

// Handgeschreven uitleg bij de startartikelen (eigen duiding).
const BRIEFS = {
  "445187e72cb0": {
    short: "Exchange-lek", themes: ["internet", "misbruik", "email"],
    chain: ["E-mail met een truc komt binnen", "Medewerker opent hem in webmail", "Script handelt namens de medewerker", "Mail meelezen of versturen"],
    colleague: "Een mailtje openen in de webmail van onze eigen Exchange-server kan genoeg zijn om iemand anders namens jou te laten handelen.",
    why: "Fraude vanuit een echt account is moeilijk te herkennen, en meegelezen mail kan een datalek zijn.",
    risk: "Betaalfraude, uitlekken van vertrouwelijke mail en mogelijk een meldplichtig incident.",
    ask: "Akkoord om de noodmaatregel nu te controleren of toe te passen, en een besluit over webmail die van buiten bereikbaar is.",
    qa: [["Zijn wij geraakt?", "Alleen als we zelf een Exchange-server draaien. Exchange Online is volgens Microsoft niet getroffen. Dat moeten we controleren."], ["Is er een update?", "Bij het schrijven van dit artikel nog niet, wel een tijdelijke noodmaatregel."], ["Wat merken gebruikers?", "Sommige webmailfuncties, zoals de agenda afdrukken, kunnen anders werken."]],
  },
  "1ce9b282ffc5": {
    short: "Syncjacking", themes: ["toegang"],
    chain: ["Iemand krijgt rechten in Active Directory", "Hij koppelt zijn account aan een cloudaccount", "De synchronisatie neemt dat over", "Beheerrechten in Microsoft 365"],
    colleague: "Wie in ons oude gebruikersbeheer genoeg mag, kon doorgroeien tot beheerder in de cloud.",
    why: "Eén gehackt beheeraccount op kantoor kan dan de hele Microsoft 365-omgeving raken.",
    risk: "Volledige overname van de tenant: mail, documenten en beveiligingsinstellingen.",
    ask: "Tijd om beheerdersaccounts na te lopen en beheerrollen alleen aan aparte cloudaccounts te geven.",
    qa: [["Microsoft heeft het toch opgelost?", "Microsoft blokkeert de koppeling nu voor accounts met een beheerrol. Zelf moeten we fouten controleren en onze inrichting nalopen."], ["Is het misbruikt?", "Er is geen misbruik gemeld. De techniek was wel al lang bekend."], ["Wat kost het?", "Vooral tijd van beheerders. Voor tijdelijke beheerrechten (PIM) is een Entra ID P2- of Governance-licentie nodig."]],
  },
  "f9c7d4fec16a": {
    short: "Azure API-lek", themes: ["internet", "misbruik", "geheimen", "leverancier"],
    chain: ["Aanvaller benadert de API-dienst", "Een controle ontbreekt", "Sleutels en wachtwoorden zijn leesbaar", "Toegang tot achterliggende systemen"],
    colleague: "Microsoft heeft het gat gedicht, maar gestolen sleutels werken nog tot wij ze vervangen.",
    why: "De achterliggende systemen kunnen gevoelige gegevens bevatten.",
    risk: "Stille toegang tot koppelingen en gegevens, ook na de reparatie.",
    ask: "Vaststellen of we de Classic-versie gebruiken en zo ja, ruimte voor het vervangen van alle sleutels.",
    qa: [["Zijn wij geraakt?", "Alleen bij gebruik van API Management Classic. Dat controleren we eerst."], ["Kunnen we wachten?", "Nee, als we het gebruiken: het lek is actief misbruikt."], ["Geeft vervangen storing?", "Met een tweede sleutel kan het vaak zonder uitval, maar afnemers moeten meewerken."]],
  },
  "b4bc361e2f2d": {
    short: "Cyberbeveiligingswet", themes: ["plicht", "leverancier"],
    chain: ["De wet geldt voor veel organisaties", "Beveiliging moet aantoonbaar zijn", "Ernstige incidenten moeten snel gemeld", "Bestuurders zijn verantwoordelijk"],
    colleague: "Goede beveiliging is voor veel organisaties nu een wettelijke plicht, inclusief snel melden.",
    why: "Bestuurders dragen zelf verantwoordelijkheid en toezichthouders kunnen ingrijpen.",
    risk: "Niet op tijd kunnen melden, niet kunnen aantonen wat geregeld is en handhaving.",
    ask: "Een eigenaar, een gap-analyse tegen de BIO2 of passende norm, en een geoefende meldprocedure.",
    qa: [["Geldt dit voor ons?", "Dat hangt af van sector en omvang. Overheden vallen er grotendeels onder; laat het juridisch bevestigen."], ["Zijn we klaar?", "Dat weten we pas na een gap-analyse."], ["Sinds wanneer?", "Sinds 15 augustus 2026."]],
  },
};

const PRODUCTS = ["Exchange", "Entra", "SharePoint", "Windows", "Azure", "Defender", "Intune", "Fortinet", "Cisco", "Citrix", "Ivanti", "VMware", "Chrome", "Linux"];
// Bundels van MSRC-kwetsbaarheden zijn geen incidenten: ze doen niet mee aan verbanden en onderwerpen.
const plain = () => articles.filter(a => a.kind !== "bundel");
const haystack = a => `${a.title} ${a.summary} ${a.original?.title || ""} ${a.original?.summary || ""}`;
const productsOf = a => PRODUCTS.filter(p => new RegExp(`\\b${p}`, "i").test(haystack(a)));
const themesOf = a => BRIEFS[a.id]?.themes || THEMES.filter(t => t.re.test(haystack(a))
  || (t.key === "misbruik" && (a.likelihood?.kev || a.likelihood?.exploitedReported))
  || (t.key === "plicht" && a.categories.some(c => c.startsWith("wet-")))).map(t => t.key);
const theme = k => THEMES.find(t => t.key === k);
const shortName = a => BRIEFS[a.id]?.short || (a.title.length > 34 ? a.title.slice(0, 33) + "…" : a.title);

// Eigen duiding: de wet raakt elk incident via zorgplicht en meldplicht.
const LAW = "b4bc361e2f2d";
const lawLink = (a, b) => (a.id === LAW) !== (b.id === LAW) && [a.id, b.id].includes(LAW) && BRIEFS[a.id] && BRIEFS[b.id];

// Waarom horen twee berichten bij elkaar? Sterkste reden eerst.
function relations(a) {
  const mineThemes = themesOf(a), mineProducts = productsOf(a);
  return plain().filter(b => b.id !== a.id).map(b => {
    const cve = a.cves.filter(c => b.cves.includes(c)), prod = mineProducts.filter(p => productsOf(b).includes(p)), th = mineThemes.filter(t => themesOf(b).includes(t));
    const why = [];
    if (cve.length) why.push(`Zelfde kwetsbaarheid: ${cve.join(", ")}`);
    if (prod.length) why.push(`Zelfde product: ${prod.join(", ")}`);
    if (th.length) why.push(`Zelfde onderwerp: ${th.map(t => theme(t).name.toLowerCase()).join(", ")}`);
    const law = lawLink(a, b);
    if (law) why.push("Wettelijk verband (eigen duiding): als je onder de wet valt, moet je dit soort risico's aantoonbaar beheersen en ernstige incidenten melden");
    return { b, why, score: cve.length * 10 + prod.length * 3 + th.length + (law ? 1 : 0) };
  }).filter(r => r.score > 0).sort((x, y) => y.score - x.score || y.b.updated.localeCompare(x.b.updated)).slice(0, 5);
}

function briefOf(a) {
  return BRIEFS[a.id] || {
    colleague: a.summary, why: `${a.priorityReason} Geraakt: ${a.relevance.reason.replace(/^Geraakt: /, "")}`, risk: a.impact || "Nog niet beoordeeld. Lees de bron voordat je een uitspraak doet.",
    ask: a.actionRequired ? "Tijd om te controleren of dit op onze omgeving van toepassing is." : "Geen besluit nodig; ter informatie.", qa: [], chain: null, automatic: true,
  };
}
const briefText = a => {
  const x = briefOf(a);
  return [`${a.title}`, ``, `Wat is er aan de hand: ${x.colleague}`, `Waarom dit ons raakt: ${x.why}`, `Als we niets doen: ${x.risk}`, `Wat we vragen: ${x.ask}`, `Prioriteit: ${a.priority}`, ``, `Bron: ${a.sources[0].url}`].join("\n");
};

function insightBoxes(a) {
  const x = briefOf(a), rel = relations(a);
  const chain = x.chain ? `<ol class="chain">${x.chain.map(s => `<li>${esc(s)}</li>`).join("")}</ol>` : "";
  const links = rel.length ? `<ul class="rel">${rel.map(r => `<li><a href="#/a/${esc(r.b.id)}">${esc(r.b.title)}</a><span class="muted">${esc(r.why.join(". "))}</span></li>`).join("")}</ul>` : '<p class="muted">Nog geen verwante berichten gevonden.</p>';
  return `<section class="box"><h2>Verbanden</h2>${chain ? "<h3>Van oorzaak tot gevolg</h3>" + chain : ""}<h3>Hangt samen met</h3>${links}<p class="muted">Een verband betekent dat de berichten iets delen, niet dat dezelfde aanvaller erachter zit.</p></section>
  <section class="box brief"><h2>Uitleg voor management</h2>
  ${x.automatic ? '<p class="warn">Automatisch samengesteld uit de brongegevens. Controleer en herschrijf dit voordat je het gebruikt.</p>' : ""}
  <dl><dt>In één zin</dt><dd>${esc(x.colleague)}</dd><dt>Waarom dit ons raakt</dt><dd>${esc(x.why)}</dd><dt>Als we niets doen</dt><dd>${esc(x.risk)}</dd><dt>Wat we vragen</dt><dd><b>${esc(x.ask)}</b></dd></dl>
  ${x.qa.length ? `<h3>Vragen die je kunt verwachten</h3>${x.qa.map(([q, r]) => `<details><summary>${esc(q)}</summary><p>${esc(r)}</p></details>`).join("")}` : ""}
  <p class="filters"><button id="copy">Kopieer als tekst</button><button id="print">Print of bewaar als PDF</button></p></section>`;
}
function bindInsights(a) {
  $("#copy")?.addEventListener("click", async e => {
    try { await navigator.clipboard.writeText(briefText(a)); e.target.textContent = "Gekopieerd"; }
    catch { e.target.textContent = "Kopiëren lukt niet in deze browser"; }
  });
  $("#print")?.addEventListener("click", () => print());
}

// ---- pagina Verbanden ----
function storyline() {
  const top = [...plain()].sort(byImportance).filter(a => a.actionRequired).slice(0, 3);
  if (!top.length) return null;
  const common = THEMES.map(t => ({ t, n: plain().filter(a => themesOf(a).includes(t.key)).length })).filter(x => x.n > 1).sort((a, b) => b.n - a.n).slice(0, 2);
  return { common, top: top.map(a => ({ a, ask: briefOf(a).ask })) };
}
const storyText = s => ["De rode draad", ...s.common.map(c => `- ${c.t.name}: ${c.n} berichten. ${c.t.lesson}`), "", "Wat we vragen", ...s.top.map((x, i) => `${i + 1}. ${shortName(x.a)} (${x.a.priority}): ${x.ask}`)].join("\n");
function storyBox() {
  const s = storyline();
  if (!s) return "";
  return `<section class="box brief"><h2>De rode draad voor management</h2>
  ${s.common.length ? `<ul>${s.common.map(c => `<li><b>${c.t.name}</b> komt in ${c.n} berichten terug. ${c.t.lesson}</li>`).join("")}</ul>` : ""}
  <h3>Wat we vragen</h3><ol>${s.top.map(x => `<li><a href="#/a/${esc(x.a.id)}">${esc(shortName(x.a))}</a> (${esc(x.a.priority)}): ${esc(x.ask)}</li>`).join("")}</ol>
  <p class="filters"><button id="copy-story">Kopieer als tekst</button></p></section>`;
}
let focus = null;
function connectionsPage() {
  const items = [...plain()].sort(byImportance).slice(0, 12);
  const used = THEMES.filter(t => items.some(a => themesOf(a).includes(t.key)));
  const row = 52, height = Math.max(items.length, used.length) * row + 8;
  const y = (i, n) => (height - n * row) / 2 + i * row + row / 2;
  const on = (aid, key) => !focus || focus === aid || focus === key ? " on" : "";
  const lines = items.flatMap((a, i) => themesOf(a).map(k => {
    const j = used.findIndex(t => t.key === k), y1 = y(i, items.length), y2 = y(j, used.length);
    return `<path class="edge${on(a.id, k)}" d="M330 ${y1} C 450 ${y1}, 450 ${y2}, 570 ${y2}"/>`;
  })).join("");
  const node = (id, x, cy, text, cls) => `<g class="node ${cls}" data-focus="${esc(id)}" tabindex="0" role="button" aria-pressed="${focus === id}"><rect x="${x}" y="${cy - 20}" width="320" height="40" rx="8"/><text x="${x + 14}" y="${cy + 5}">${esc(text)}</text></g>`;
  const active = a => !focus || a.id === focus || themesOf(a).includes(focus);
  const themeActive = t => !focus || t.key === focus || items.some(a => a.id === focus && themesOf(a).includes(t.key));
  const picked = items.find(a => a.id === focus);
  const cards = used.filter(themeActive).map(t => {
    const list = plain().filter(a => themesOf(a).includes(t.key)).sort(byImportance);
    return `<section class="box"><h2>${t.name} <span class="muted">${list.length} ${list.length === 1 ? "bericht" : "berichten"}</span></h2><p>${t.plain}</p>
      <dl><dt>De les</dt><dd>${t.lesson}</dd><dt>Zo zeg je het</dt><dd>"${t.say}"</dd></dl>
      <ul class="rel">${list.slice(0, 6).map(a => `<li><a href="#/a/${esc(a.id)}">${esc(a.title)}</a><span class="muted">${esc(a.priority)}</span></li>`).join("")}</ul></section>`;
  }).join("");
  return `<h1>Verbanden</h1><p>Links de belangrijkste berichten, rechts wat ze met elkaar gemeen hebben. Klik op een blok om alleen die lijnen te zien.</p>
  ${storyBox()}
  <div class="tw"><svg class="map" viewBox="0 0 900 ${height}" width="900" height="${height}" aria-label="Verbanden tussen berichten en onderwerpen">${lines}
    ${items.map((a, i) => node(a.id, 10, y(i, items.length), shortName(a), `${a.priority}${active(a) ? "" : " dim"}`)).join("")}
    ${used.map((t, j) => node(t.key, 570, y(j, used.length), `${t.name} (${items.filter(a => themesOf(a).includes(t.key)).length})`, `theme${themeActive(t) ? "" : " dim"}`)).join("")}</svg></div>
  ${focus ? `<p class="filters"><button id="reset">Toon alles</button>${picked ? `<a href="#/a/${esc(picked.id)}">Open ${esc(shortName(picked))}</a>` : ""}</p>` : ""}
  ${cards || '<p class="muted">Nog geen verbanden.</p>'}
  <p class="muted">De koppelingen zijn bij de startartikelen handmatig gelegd en bij nieuwe berichten automatisch op trefwoorden. Controleer een verband voordat je het presenteert.</p>`;
}
function bindConnections() {
  const show = id => {
    focus = focus === id ? null : id;
    const y = scrollY;
    $("#app").innerHTML = connectionsPage();
    bindConnections();
    scrollTo(0, y);
  };
  document.querySelectorAll("[data-focus]").forEach(n => {
    n.addEventListener("click", () => show(n.dataset.focus));
    n.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); show(n.dataset.focus); } });
  });
  $("#copy-story")?.addEventListener("click", async e => {
    try { await navigator.clipboard.writeText(storyText(storyline())); e.target.textContent = "Gekopieerd"; }
    catch { e.target.textContent = "Kopiëren lukt niet in deze browser"; }
  });
  $("#reset")?.addEventListener("click", () => show(focus));
}
