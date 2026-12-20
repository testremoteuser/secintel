"use strict";
const $ = s => document.querySelector(s);
const app = $("#app");
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const link = (url, text) => /^https?:\/\//i.test(url || "") ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text || url)}</a>` : esc(text || "");
const fmt = (s, time) => s ? new Intl.DateTimeFormat("nl-NL", { timeZone: "Europe/Amsterdam", day: "numeric", month: "short", year: "numeric", ...(time ? { hour: "2-digit", minute: "2-digit" } : {}) }).format(new Date(s)) : "onbekend";
const ORDER = { Kritiek: 0, Hoog: 1, Gemiddeld: 2, Laag: 3 };
const CATS = { "wet-nl": "Nederlandse wetgeving", "wet-eu": "Europese wetgeving", aanvallen: "Cyberaanvallen", datalekken: "Datalekken", kwetsbaarheden: "Kwetsbaarheden", microsoft: "Microsoft Security", entra: "Microsoft Entra", defender: "Microsoft Defender", purview: "Microsoft Purview", azure: "Azure Security", overheid: "Overheidssector", technieken: "Nieuwe beveiligingstechnieken" };

// ---- persoonlijke opvolging (alleen in deze browser) ----
const KEY = "secintel.followup.v1";
let mine = {}, storageOk = true;
try { mine = JSON.parse(localStorage.getItem(KEY)) || {}; } catch { storageOk = false; }
function setMine(id, patch) {
  mine[id] = { ...mine[id], ...patch, changed: new Date().toISOString() };
  try { localStorage.setItem(KEY, JSON.stringify(mine)); } catch { storageOk = false; }
}
const my = id => mine[id] || {};
const actionOpen = a => my(a.id).action !== "done" && (my(a.id).action === "open" || a.actionRequired);

let articles = [], status = {}, sources = [], archives = [];
const json = async p => { const r = await fetch(p, { cache: "no-cache" }); if (!r.ok) throw new Error(p + " " + r.status); return r.json(); };

const byImportance = (a, b) => ORDER[a.priority] - ORDER[b.priority] || b.relevance.score - a.relevance.score || b.updated.localeCompare(a.updated);
const byDate = (a, b) => b.updated.localeCompare(a.updated);

// Elk bericht hoort in precies één onderwerp; de volgorde bepaalt welk.
const GROUPS = [
  ["wet", "Wet- en regelgeving", ["wet-nl", "wet-eu"]],
  ["microsoft", "Microsoft Security", ["microsoft", "entra", "defender", "purview", "azure"]],
  ["aanvallen", "Aanvallen en datalekken", ["aanvallen", "datalekken"]],
  ["kwetsbaar", "Kwetsbaarheden", ["kwetsbaarheden"]],
  ["techniek", "Nieuwe technieken", ["technieken"]],
  ["overig", "Overig", []],
];
const groupOf = a => GROUPS.find(g => g[2].some(c => a.categories.includes(c))) || GROUPS.at(-1);
const label = a => { const g = groupOf(a); return `<span class="tag g-${g[0]}">${g[1]}</span>`; };
const meta = a => {
  const m = my(a.id);
  return `<div class="meta">${label(a)}${a.kind === "bundel" ? `<span class="tag">Bundel · ${esc(a.bundleCount ?? "")} kwetsbaarheden</span>` : ""}<span class="tag" title="Afgeleid uit het soort bronnen; geen oordeel over de inhoud">${esc(certainty(a))}</span><span class="p ${esc(a.priority)}">${esc(a.priority)}</span>${m.action === "done" ? "<span>Actie afgerond</span>" : actionOpen(a) ? "<span>Actie vereist</span>" : ""}${m.fav ? "<span>Opgeslagen</span>" : ""}</div>`;
};
const foot = a => `<div class="foot">${esc(a.sources[0].name)}${a.sources.length > 1 ? ` en ${a.sources.length - 1} andere` : ""} · ${fmt(a.published)} · relevantie ${a.relevance.score}/5</div>`;
const card = a => `<article class="card g-${groupOf(a)[0]}${my(a.id).read ? " read" : ""}">${meta(a)}<a class="t" href="#/a/${esc(a.id)}">${esc(a.title)}</a><p>${esc(a.summary)}</p>${foot(a)}</article>`;
const grid = (items, empty = "Niets gevonden.") => items.length ? `<div class="list">${items.map(card).join("")}</div>` : `<p class="muted">${empty}</p>`;

let leadId = null, tab = "alles";
const TABS = [["alles", "Alles", () => true], ["actie", "Actie vereist", actionOpen],
  ...GROUPS.map(g => [g[0], g[1], a => groupOf(a) === g]),
  ["nleu", "Nederland en Europa", a => a.region !== "INT" || a.categories.some(c => c.startsWith("wet-"))]];

function topics() {
  const open = GROUPS.map(g => [g, articles.filter(a => groupOf(a) === g).sort(byDate)]).filter(x => x[1].length);
  const chosen = TABS.find(t => t[0] === tab);
  const body = tab === "alles"
    ? open.map(([g, list]) => `<h3 class="group g-${g[0]}">${g[1]} <span>${list.length}</span></h3>${grid(list.slice(0, 4))}${list.length > 4 ? `<p class="more"><button data-tab="${g[0]}">Toon alle ${list.length}</button></p>` : ""}`).join("")
    : grid(articles.filter(chosen[2]).sort(byImportance).slice(0, 50), "Geen berichten in dit onderwerp.");
  return `<div class="chips" role="group" aria-label="Onderwerp">${TABS.map(([k, name, fn]) => [k, name, articles.filter(fn).length]).filter(t => t[2] || t[0] === tab).map(([k, name, n]) => `<button data-tab="${k}" aria-pressed="${k === tab}">${name} <span>${n}</span></button>`).join("")}</div>${body}`;
}
function bindTopics() {
  document.querySelectorAll("[data-tab]").forEach(b => b.addEventListener("click", () => {
    tab = b.dataset.tab;
    $("#topics").innerHTML = topics();
    bindTopics();
  }));
}

function dashboard() {
  const last = status.lastSuccess, ref = last ? new Date(last) - 864e5 : 0;
  const fresh = last ? articles.filter(a => new Date(a.firstSeen) > ref && a.analysisType !== "handmatig") : [];
  const stale = !last || Date.now() - new Date(last) > 30 * 36e5;
  const [lead, ...rest] = [...articles].filter(a => Date.now() - new Date(a.updated) < 14 * 864e5).sort(byImportance).slice(0, 3);
  leadId = lead?.id || null;
  const feeds = (status.ok || 0) + (status.failed || 0);
  return `<p class="date">${new Intl.DateTimeFormat("nl-NL", { timeZone: "Europe/Amsterdam", weekday: "long", day: "numeric", month: "long", year: "numeric" }).format(new Date())}</p>
  <h1>Vandaag eerst lezen</h1>
  <p class="log"><span>${last ? `Gecontroleerd <b>${fmt(last, true)}</b>` : "<b>Nog niet automatisch gecontroleerd</b>"}</span>
    <a href="#/bronnen">${feeds ? `<b>${status.ok || 0}</b> van ${feeds} feeds bereikbaar` : "Bronstatus volgt na de eerste update"}</a>
    <span><b>${fresh.length}</b> nieuw</span>
    <a href="#/feed?prio=Kritiek"><b>${articles.filter(a => a.priority === "Kritiek").length}</b> kritiek</a>
    <a href="#/feed?actie=1"><b>${articles.filter(actionOpen).length}</b> met actie</a></p>
  ${stale ? `<div class="warn">${last ? "De gegevens zijn ouder dan 30 uur. Controleer de workflow in GitHub." : "Er is nog geen nieuws verzameld: je ziet alleen de startartikelen. Start in GitHub: Actions, Dagelijkse security-update, Run workflow."}</div>` : ""}
  ${lead ? `<section class="lead g-${groupOf(lead)[0]}">${meta(lead)}<h2><a href="#/a/${esc(lead.id)}">${esc(lead.title)}</a></h2><p>${esc(lead.summary)}</p><div id="lead-actions"></div>${foot(lead)}</section>` : '<p class="muted">Geen berichten van de laatste 14 dagen.</p>'}
  ${rest.length ? `<div class="pair">${rest.map(card).join("")}</div>` : ""}
  <h2>Per onderwerp</h2><div id="topics">${topics()}</div>`;
}

// Eerste stappen uit het actieplan van het belangrijkste bericht.
async function fillLead() {
  const id = leadId;
  if (!id) return;
  try {
    const role = (await json(`data/articles/${id}.json`)).analysis?.role;
    const el = $("#lead-actions");
    if (role && el && id === leadId) el.innerHTML = `<h3>${esc(role.outcome)}</h3><ol>${role.actions.slice(0, 3).map(x => `<li>${esc(x)}</li>`).join("")}</ol><p class="more"><a href="#/a/${esc(id)}">Volledig actieplan en maatregelen</a></p>`;
  } catch { /* zonder actieplan blijft het bericht gewoon leesbaar */ }
}

// ---- nieuwsfeed ----
let shown = 30, archiveLoaded = false;
function feed(params) {
  const opt = (v, t, cur) => `<option value="${v}"${v === cur ? " selected" : ""}>${t}</option>`;
  const f = k => params.get(k) || "";
  return `<h1>Nieuws</h1><nav class="chips" aria-label="Onderwerp"><a href="#/feed"${f("groep") ? "" : ' class="on"'}>Alles</a>${GROUPS.map(g => `<a href="#/feed?groep=${g[0]}"${f("groep") === g[0] ? ' class="on"' : ""}>${g[1]}</a>`).join("")}</nav><form class="filters" id="filters"><input type="hidden" name="groep" value="${esc(f("groep"))}">
  <input type="search" name="q" placeholder="Zoek in titel, samenvatting, CVE of bron" value="${esc(f("q"))}">
  <select name="cat" aria-label="Categorie">${opt("", "Alle categorieën", f("cat"))}${Object.entries(CATS).map(([k, v]) => opt(k, v, f("cat"))).join("")}</select>
  <select name="prio" aria-label="Prioriteit">${opt("", "Alle prioriteiten", f("prio"))}${Object.keys(ORDER).map(k => opt(k, k, f("prio"))).join("")}</select>
  <select name="rel" aria-label="Relevantie">${opt("", "Elke relevantie", f("rel"))}${[5, 4, 3, 2].map(n => opt(String(n), `Relevantie ${n}+`, f("rel"))).join("")}</select>
  <select name="dagen" aria-label="Periode">${opt("", "Alle datums", f("dagen"))}${opt("1", "Laatste 24 uur", f("dagen"))}${opt("7", "Laatste 7 dagen", f("dagen"))}${opt("30", "Laatste 30 dagen", f("dagen"))}</select>
  <label>Vanaf <input type="date" name="van" value="${esc(f("van"))}"></label>
  <label>T/m <input type="date" name="tot" value="${esc(f("tot"))}"></label>
  <select name="actie" aria-label="Actie">${opt("", "Actie: alles", f("actie"))}${opt("1", "Actie vereist", f("actie"))}</select>
  </form><div id="results"></div>`;
}
function results(params) {
  const f = k => params.get(k) || "";
  const words = f("q").toLowerCase().split(/\s+/).filter(Boolean);
  const list = articles.filter(a => {
    const hay = [a.title, a.summary, ...a.cves, ...a.sources.map(s => s.name + " " + s.title)].join(" ").toLowerCase();
    const day = a.published.slice(0, 10);
    return words.every(w => hay.includes(w))
      && (!f("cat") || a.categories.includes(f("cat")))
      && (!f("groep") || groupOf(a)[0] === f("groep"))
      && (f("regio") !== "eu" || a.region !== "INT" || a.categories.some(c => c.startsWith("wet-")))
      && (!f("prio") || a.priority === f("prio"))
      && (!f("rel") || a.relevance.score >= +f("rel"))
      && (!f("dagen") || Date.now() - new Date(a.updated) < +f("dagen") * 864e5)
      && (!f("van") || day >= f("van")) && (!f("tot") || day <= f("tot"))
      && (!f("actie") || actionOpen(a));
  }).sort(byDate);
  $("#results").innerHTML = `<p class="muted">${list.length} artikelen</p>${grid(list.slice(0, shown))}
    ${list.length > shown ? '<p><button id="more">Meer tonen</button></p>' : ""}
    ${archives.length && !archiveLoaded ? '<p><button id="archive">Ook in het archief zoeken</button></p>' : ""}`;
  $("#more")?.addEventListener("click", () => { shown += 30; results(params); });
  $("#archive")?.addEventListener("click", loadArchive);
}
async function loadArchive() {
  if (archiveLoaded) return;
  const parts = await Promise.all(archives.map(y => json(`data/archive-${y}.json`)));
  const have = new Set(articles.map(a => a.id));
  parts.forEach(p => articles.push(...p.articles.filter(a => !have.has(a.id))));
  archiveLoaded = true;
  route();
}

// ---- artikelpagina ----
const list = (items, ordered) => items?.length ? `<${ordered ? "ol" : "ul"}>${items.map(i => `<li>${esc(i)}</li>`).join("")}</${ordered ? "ol" : "ul"}>` : '<p class="muted">Niet bekend.</p>';
const dl = pairs => `<dl>${pairs.filter(p => p[1]).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;
const box = (title, body, cls = "") => `<section class="box ${cls}"><h2>${title}</h2>${body}</section>`;
const sentences = t => String(t || "").split(/(?<=[.!?])\s+(?=[A-Z0-9])/).filter(Boolean);

function certainty(a) {
  if (a.kind === "bundel") return "Officiële bron (MSRC)";
  if (a.analysisType === "handmatig" || a.analysisType === "ai") return "Analyse";
  const src = a.sources || [];
  if (src.some(s => s.primary && ["officieel", "CERT"].includes(s.type))) return "Bevestigd door officiële bron";
  return src.length >= 2 ? "Door meerdere bronnen gemeld" : "Voorlopig: één bron";
}

function bundleHtml(b) {
  const bundled = b.items.filter(i => !i.standalone).length;
  const products = [...new Set(b.items.flatMap(i => i.products?.length ? i.products : []))].sort();
  const num = (v, f) => v == null ? "niet beschikbaar" : f(v);
  const row = i => `<li data-q="${esc([i.cve, i.title, ...(i.products || []), ...(i.kb || [])].join(" ").toLowerCase())}" data-prio="${esc(i.priority)}" data-prod="${esc((i.products || []).join("|"))}">
    <div class="meta"><a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">${esc(i.cve)}</a><span class="p ${esc(i.priority)}">${esc(i.priority)}</span>${i.kev ? '<span class="tag">CISA KEV</span>' : ""}${i.exploited && !i.kev ? '<span class="tag">Misbruik gemeld</span>' : ""}</div>
    <div>${esc(i.title)}</div>
    <p class="muted">Gepubliceerd ${esc(fmt(i.published))}. Producten: ${i.products?.length ? esc(i.products.join(", ")) : "niet in de feed"}. KB: ${i.kb?.length ? esc(i.kb.join(", ")) : "niet in de feed"}.
    CVSS: ${num(i.cvss, v => esc(v) + (i.cvssVector ? " (" + esc(i.cvssVector) + ")" : ""))}. EPSS: ${num(i.epss, v => (v * 100).toFixed(1) + "%")}. Relevantie ${esc(i.relevance?.score ?? "?")}/5: ${esc((i.relevance?.reason || "").replace(/^Geraakt: /, ""))}</p>
    ${i.assessment ? `<details><summary>Beoordeling per as</summary><ul><li>Ernst: ${esc(i.assessment.severity)}</li><li>Misbruik: ${esc(i.assessment.exploitation)}</li><li>Kans: ${esc(i.assessment.likelihood)}</li><li>Relevantie: ${esc(i.assessment.relevance)}</li><li>Prioriteit: ${esc(i.assessment.priority)}</li></ul></details>` : ""}
    <p class="muted">${i.articleId ? `<a href="#/a/${esc(i.articleId)}">Los bericht${i.standalone ? " (" + esc(i.standalone) + ")" : ""}</a> · ` : "Alleen in deze bundel · "}<a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">Officiële MSRC-pagina</a> · <a href="https://nvd.nist.gov/vuln/detail/${esc(i.cve)}" target="_blank" rel="noopener noreferrer">NVD</a></p></li>`;
  return box("Kwetsbaarheden in deze bundel", `<p>Deze bundel bevat ${b.items.length} kwetsbaarheden (${bundled} alleen hier, ${b.items.length - bundled} ook als los bericht), gepubliceerd op ${esc(fmt(b.day))}${b.patchTuesday ? " (Patch Tuesday)" : ""}, categorie ${esc(b.group)}${b.parts > 1 ? `, deel ${b.part} van ${b.parts}` : ""}. Wat niet in de feed staat, laten we leeg in plaats van het te schatten.</p>
    <div class="filters"><label>Zoek <input type="search" id="bq" placeholder="CVE, product of KB"></label>
    <label>Prioriteit <select id="bprio"><option value="">Alle</option>${["Kritiek", "Hoog", "Gemiddeld", "Laag"].map(p => `<option>${p}</option>`).join("")}</select></label>
    <label>Product <select id="bprod"><option value="">Alle</option>${products.map(p => `<option>${esc(p)}</option>`).join("")}</select></label>
    <span class="muted" id="bcount" aria-live="polite"></span></div><ul class="rel" id="blist">${b.items.map(row).join("")}</ul>`);
}

function bindBundle() {
  const list = $("#blist");
  if (!list) return;
  const apply = () => {
    const q = $("#bq").value.trim().toLowerCase(), prio = $("#bprio").value, prod = $("#bprod").value;
    let n = 0;
    list.querySelectorAll(":scope > li").forEach(li => {
      const show = (!q || li.dataset.q.includes(q)) && (!prio || li.dataset.prio === prio) && (!prod || li.dataset.prod.split("|").includes(prod));
      li.hidden = !show;
      n += show;
    });
    $("#bcount").textContent = `${n} van ${list.children.length} zichtbaar`;
  };
  ["input", "change"].forEach(ev => ["#bq", "#bprio", "#bprod"].forEach(id => $(id).addEventListener(ev, apply)));
  apply();
}

function analysisHtml(x) {
  const h = x.happened, t = x.technical;
  const measures = ["Preventie", "Detectie", "Respons", "Herstel"].map(p => {
    const ms = x.measures.filter(m => m.phase === p);
    return ms.length ? `<h3>${p}</h3>` + ms.map(m => `<details><summary>${esc(m.name)} <span class="muted">${esc(m.level)}</span></summary>${dl([
      ["Wat configureren", esc(m.configure)], ["Waarom", esc(m.why)], ["Product", esc(m.product)], ["Waar", esc(m.where)],
      ["Stappen", list(m.steps, true)], ["Aanbevolen", esc(m.recommended)], ["Controleren", esc(m.verify)], ["Licentie", esc(m.license)],
      ["Neveneffecten", esc(m.sideEffects)], ["Afhankelijk van", esc(m.dependsOn)],
      ["Documentatie", m.docUrl ? link(m.docUrl, "Officiële documentatie") : "Geen link bevestigd: controleer deze maatregel vóór gebruik."]])}</details>`).join("") : "";
  }).join("");
  return box("Leg het uit alsof ik 5 jaar oud ben", `<p>${esc(x.eli5)}</p>`, "eli5")
    + box("Wat is er precies gebeurd?", dl([["Wat", esc(h.what)], ["Wie", esc(h.who)], ["Wanneer", esc(h.when)], ["Waarom", esc(h.why)], ["Hoe", esc(h.how)], ["Techniek", esc(h.technique)], ["Impact", esc(h.impact)], ["Belang", esc(h.importance)]])
      + `<h3>Bevestigde feiten</h3>${list(h.facts)}<h3>Verklaringen van betrokkenen</h3>${list(h.claims)}<h3>Analyses van onderzoekers</h3>${list(h.research)}<h3>Nog onbekend</h3>${list(h.unknown)}`)
    + box("Praktijkvoorbeeld", `<p>${esc(x.practice)}</p>`)
    + box("Technische analyse", dl([["Aanvalsvector", esc(t.vector)], ["Componenten", esc(t.components)], ["Oorzaak", esc(t.cause)], ["Aanvalsketen", t.chain.length ? list(t.chain, true) : ""], ["Systemen", esc(t.systems)], ["IOC's", t.iocs.length ? list(t.iocs) : "Geen bevestigde IOC's in de bronnen."],
      ["MITRE ATT&CK", t.mitre.map(m => `${esc(m.id)} ${esc(m.name)}`).join("<br>")], ["CVE", t.cves.map(c => link("https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(c), c)).join(", ")], ["Detectie", list(t.detection)], ["Patches / mitigaties", esc(t.patches)]]))
    + box("Welke maatregelen kan ik treffen?", measures)
    + box("Wat moet ik hiermee vanuit mijn functie?", `<p><b>${esc(x.role.outcome)}</b>. ${esc(x.role.reason)}</p><h3>Actieplan</h3>${list(x.role.actions, true)}<h3>Binnen mijn rol</h3><p>${esc(x.role.ownRole)}</p><h3>Escaleren</h3><ul>${x.role.escalate.map(e => `<li><b>${esc(e.to)}</b>: ${esc(e.what)}</li>`).join("")}</ul>`)
    + box("Leerpunten", `<ul>${x.learning.map(l => `<li><b>${esc(l.topic)}</b>: ${esc(l.detail)} ${l.url ? link(l.url, "documentatie") : ""}</li>`).join("")}</ul>`);
}

async function articlePage(id) {
  let a = articles.find(x => x.id === id);
  if (!/^[a-f0-9]{12}$/.test(id)) return "<p>Artikel niet gevonden.</p>";
  let full;
  try { full = await json(`data/articles/${id}.json`); } catch { return "<p>Artikel niet gevonden.</p>"; }
  a = a || full;
  const m = my(id), r = a.relevance;
  const btn = (k, on, label) => `<button data-toggle="${k}" aria-pressed="${!!on}">${label}</button>`;
  const yes = v => v ? "ja" : "nee";
  const origin = { handmatig: "Deze analyse is door Claude geschreven bij het bouwen van het platform, op basis van de bronnen onderaan. Controleer configuratiestappen vóór gebruik.", ai: "Deze analyse is automatisch door AI gemaakt en niet door een mens gecontroleerd. Verifieer configuratiestappen met de documentatie.", automatisch: a.kind === "bundel" ? "Dit is een automatisch samengestelde bundel van kwetsbaarheden uit de Microsoft Security Update Guide, geen los incident. Er is geen analyse gemaakt." : "Alleen automatisch verzameld en gecategoriseerd. Voor dit bericht is nog geen uitgebreide analyse gemaakt." };
  return `<p><a href="#/feed">Terug naar nieuws</a></p>
  <div class="article">${meta(a)}
  <h1>${esc(a.title)}</h1><nav class="jump" id="jump" aria-label="Op deze pagina"></nav>
  ${box("In het kort", list(sentences(a.summary)))}
  ${a.original ? `<p class="warn">Automatisch vertaald uit het Engels, dit kan fouten bevatten. Oorspronkelijke titel: ${esc(a.original.title)}</p>` : ""}
  ${a.kind === "bundel" ? "" : insightBoxes(a)}
  <div class="filters">${btn("read", m.read, "Gelezen")}${btn("fav", m.fav, "Opslaan")}${btn("open", m.action === "open", "Actie vereist")}${btn("done", m.action === "done", "Actie afgerond")}</div>
  ${box("Gegevens", dl([["Publicatiedatum", fmt(a.published)], ["Datum gebeurtenis", /^\d{4}-\d{2}-\d{2}$/.test(a.eventDate) ? fmt(a.eventDate) : esc(a.eventDate || "onbekend")], ["Laatste update", fmt(a.updated)], ["Bron", link(a.sources[0].url, a.sources[0].name)],
    ["Status wetgeving", a.legalStatus && a.legalStatus !== "niet van toepassing" ? esc(a.legalStatus) : ""], ["Waarom deze prioriteit", esc(a.priorityReason)],
    ["Ernst (CVSS)", a.severity?.cvss ? `${esc(a.severity.cvss)} (${esc(a.severity.source)})` : "onbekend"],
    ["Kans op misbruik", [a.likelihood?.kev ? "staat in CISA KEV" : "", a.likelihood?.exploitedReported ? "misbruik gemeld" : "", a.likelihood?.epss != null ? `EPSS ${(a.likelihood.epss * 100).toFixed(1)}%` : ""].filter(Boolean).join(", ") || "geen misbruik gemeld in de bronnen"],
    ["Impact", esc(a.impact)], ["Relevantie", `${esc(r.reason)}<br><span class="muted">Microsoft: ${yes(r.microsoft)} · NL: ${yes(r.nl)} · EU: ${yes(r.eu)} · Overheid: ${yes(r.government)}</span>`], ["Categorieën", a.categories.map(c => esc(CATS[c] || c)).join(", ")]]))}
  <div class="warn">${origin[a.analysisType] || ""}</div>
  ${full.bundle ? bundleHtml(full.bundle) : ""}
  ${full.analysis ? analysisHtml(full.analysis) : ""}
  ${box("Mijn notities", `<textarea id="note" aria-label="Notities" placeholder="Geen klant- of tenantgevoelige gegevens">${esc(m.note)}</textarea><span class="muted">Wordt bewaard in deze browser.</span>`)}
  ${box("Bronnen", `<ul>${a.sources.map((s, i) => `<li>${link(s.url, s.title)}<br><span class="muted">${esc(s.name)} · ${fmt(s.published)} · ${s.primary ? "primaire" : "secundaire"} bron · betrouwbaarheid ${esc(s.reliability)}/5${i === 0 ? " · basis van dit bericht" : ""}</span></li>`).join("")}${(full.analysis?.docs || []).map(d => `<li>${link(d.url, d.title)}<br><span class="muted">Technische documentatie</span></li>`).join("")}</ul>`
    + (full.updates?.length ? `<h3>Updates</h3><ul>${full.updates.map(u => `<li>${fmt(u.date)}: ${esc(u.note)}</li>`).join("")}</ul>` : ""))}</div>`;
}

const SHORT = { "Leg het uit alsof ik 5 jaar oud ben": "Simpel uitgelegd", "Wat is er precies gebeurd?": "Wat gebeurde", "Praktijkvoorbeeld": "Praktijk", "Technische analyse": "Techniek", "Welke maatregelen kan ik treffen?": "Maatregelen", "Wat moet ik hiermee vanuit mijn functie?": "Jouw actie", "Kwetsbaarheden in deze bundel": "Kwetsbaarheden", "Mijn notities": "Notities", "Uitleg voor management": "Voor management" };
function bindArticle(id) {
  const art = articles.find(x => x.id === id);
  if (art) { bindInsights(art); bindBundle(); }
  document.querySelectorAll(".article section.box").forEach(sec => {
    const title = sec.querySelector("h2").textContent;
    const b = document.createElement("button");
    b.textContent = SHORT[title] || title;
    b.addEventListener("click", () => sec.scrollIntoView({ block: "start" }));
    $("#jump")?.append(b);
  });
  document.querySelectorAll("[data-toggle]").forEach(b => b.addEventListener("click", () => {
    const k = b.dataset.toggle, m = my(id);
    if (k === "read" || k === "fav") setMine(id, { [k]: !m[k] });
    else setMine(id, { action: m.action === k ? "none" : k });
    route(true);
  }));
  $("#note")?.addEventListener("input", e => setMine(id, { note: e.target.value }));
}

function followUp() {
  const pick = fn => articles.filter(fn).sort(byImportance);
  return `<h1>Mijn opvolging</h1>
  <p class="muted">Deze gegevens staan alleen in deze browser. Maak regelmatig een back-up, of zet ze zo over naar een ander apparaat.</p>
  <div class="filters"><button id="export">Back-up downloaden</button><label>Back-up terugzetten <input type="file" id="import" accept="application/json"></label></div>
  <h2>Openstaande acties</h2>${grid(pick(actionOpen))}
  <h2>Afgeronde acties</h2>${grid(pick(a => my(a.id).action === "done"))}
  <h2>Opgeslagen artikelen</h2>${grid(pick(a => my(a.id).fav))}
  <h2>Eerder gelezen</h2>${grid(pick(a => my(a.id).read))}
  <h2>Met notities</h2>${grid(pick(a => my(a.id).note))}`;
}
function bindFollowUp() {
  $("#export").addEventListener("click", () => {
    const u = URL.createObjectURL(new Blob([JSON.stringify(mine, null, 1)], { type: "application/json" }));
    Object.assign(document.createElement("a"), { href: u, download: "opvolging-backup.json" }).click();
    URL.revokeObjectURL(u);
  });
  $("#import").addEventListener("change", async e => {
    try {
      const data = JSON.parse(await e.target.files[0].text());
      for (const [id, v] of Object.entries(data)) if (/^[a-f0-9]{12}$/.test(id) && (!mine[id] || (v.changed || "") > (mine[id].changed || ""))) setMine(id, v);
      route();
    } catch { alert("Dit bestand is geen geldige back-up."); }
  });
}

let health = {};
let review = [];
const VALID = { bewezen: "feed gelezen en geldig", "bewezen-door-run": "werkt in dagelijkse run", indirect: "indirect aannemelijk, nog niet bevestigd", "geen-feed": "geen feed beschikbaar", "niet-werkend": "werkt niet", geblokkeerd: "geblokkeerd (403), niet omzeild" };

function sourcesPage() {
  const st = Object.fromEntries((status.sources || []).map(s => [s.id, s]));
  return `<h1>Bronnen</h1>
  <p>Dit overzicht laat zien wat bij de laatste run echt is gecontroleerd. Volledige dekking van al het securitynieuws is niet mogelijk.</p>
  <p class="muted">Laatste run: ${status.lastRun ? fmt(status.lastRun, true) : "nog niet uitgevoerd"} · AI-analyse: ${status.aiEnabled ? "aan" : "uit"} · Toevoegen, uitschakelen of verwijderen: bewerk <code>pipeline/sources.json</code> in je repository ("enabled": false schakelt uit).</p>
  ${status.errors?.length ? `<details><summary>${status.errors.length} meldingen bij de laatste run</summary>${list(status.errors)}</details>` : ""}
  ${review.length ? `<details id="review"><summary>${review.length} grensgevallen handmatig te beoordelen (geen artikel geworden)</summary><p class="muted">Berichten van gefilterde bronnen zonder harde securityterm maar met een zwak signaal. Ze staan niet in de nieuwslijst. Beoordeel ze zelf; wil je zulke berichten van een bron altijd opnemen, zet dan <code>"filter": false</code> bij die bron.</p><ul class="rel">${review.slice(0, 50).map(i => `<li>${link(i.url, i.title)} <span class="muted">· ${esc(i.source)} · ${esc(i.region)} · ${i.published ? fmt(i.published) : ""}</span></li>`).join("")}</ul></details>` : ""}
  <div class="tw"><table><tr><th>Bron</th><th>Regio</th><th>Type</th><th>Onderwerp</th><th>Betrouwb.</th><th>Primair</th><th>Status</th><th>Laatste run</th><th>Beschikbaarheid en activiteit</th><th>Laatste succes</th></tr>
  ${sources.map(s => { const x = st[s.id] || {}; return `<tr><td>${link(s.url, s.name)}</td><td>${esc(s.region)}</td><td>${esc(s.sourceType)}</td><td>${esc(CATS[s.topic] || "algemeen")}</td><td>${s.reliability}/5</td><td>${s.primary ? "ja" : "nee"}</td><td>${esc(!s.enabled ? "uit" : x.state || "nog niet gecontroleerd")}${x.note ? `<br><span class="muted">${esc(x.note)}</span>` : ""}${s.validation ? `<br><span class="muted">Validatie: ${esc(VALID[s.validation] || s.validation)}${s.validationNote ? ". " + esc(s.validationNote) : ""}</span>` : ""}</td><td>${x.counts ? `${x.counts.found} gevonden, ${x.counts.kept} in venster, ${x.new ?? 0} nieuw, ${x.merged ?? 0} dubbel${x.newestItem ? `<br><span class="muted">nieuwste bericht ${fmt(x.newestItem)}</span>` : ""}` : "–"}</td><td>${health[s.id] ? `Beschikbaarheid: ${esc(health[s.id].availability || "–")}<br>Activiteit: ${esc(health[s.id].activity || "–")}<br><span class="muted">${health[s.id].newTotal} nieuw in ${health[s.id].runs} runs</span>` : "–"}</td><td>${x.lastSuccess ? fmt(x.lastSuccess, true) : "–"}</td></tr>`; }).join("")}</table></div>`;
}

async function route(keepScroll) {
  const [path, query] = location.hash.replace(/^#\/?/, "").split("?");
  const params = new URLSearchParams(query), [page, id] = path.split("/");
  document.querySelectorAll("header nav a").forEach(n => n.classList.toggle("on", n.dataset.nav === page));
  const y = scrollY;
  if (page === "feed") {
    app.innerHTML = feed(params);
    results(params);
    const form = $("#filters");
    form.addEventListener("submit", e => e.preventDefault());
    form.addEventListener("input", () => {
      const p = new URLSearchParams([...new FormData(form)].filter(([, v]) => v));
      history.replaceState(null, "", "#/feed?" + p);
      shown = 30; results(p);
    });
  } else if (page === "a") { app.innerHTML = await articlePage(id || ""); bindArticle(id); }
  else if (page === "verbanden") { app.innerHTML = connectionsPage(); bindConnections(); }
  else if (page === "opvolging") { app.innerHTML = followUp(); bindFollowUp(); }
  else if (page === "bronnen") app.innerHTML = sourcesPage();
  else { app.innerHTML = dashboard(); bindTopics(); fillLead(); }
  if (!storageOk) app.insertAdjacentHTML("afterbegin", '<div class="warn">Deze browser blokkeert opslag: je opvolging wordt niet bewaard.</div>');
  scrollTo(0, keepScroll === true ? y : 0);
}

(async () => {
  try {
    const [index, st, src] = await Promise.all([json("data/index.json"), json("data/status.json"), json("data/sources.json")]);
    articles = index.articles; archives = index.archives || []; status = st; sources = src;
    // Opvolging van gearchiveerde artikelen moet zichtbaar blijven.
    const have = new Set(articles.map(a => a.id));
    if (Object.keys(mine).some(id => !have.has(id)) && archives.length) await loadArchive();
    addEventListener("hashchange", () => { shown = 30; route(); });
    route();
    json("data/source-health.json").then(h => { health = h.sources || {}; if (location.hash.startsWith("#/bronnen")) route(true); }).catch(() => {});  // optioneel: bestaat pas na de eerste run met monitoring
    json("data/review-queue.json").then(r => { review = r.items || []; if (location.hash.startsWith("#/bronnen")) route(true); }).catch(() => {});
  } catch (e) {
    app.textContent = "De gegevens konden niet worden geladen: " + e.message;
  }
})();
