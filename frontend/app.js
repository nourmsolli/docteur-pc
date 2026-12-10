// Docteur PC SOC : toute la logique de la page.
// La page parle au backend Python avec fetch("/api/...").

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];
const NOMS = { critique: "Critique", eleve: "Élevé", moyen: "Moyen", faible: "Faible", info: "Info" };
const ORDRE = Object.keys(NOMS);
const TYPES = { site: "Site", code: "Code", dependances: "Dépendances" };
const STATUTS = { nouvelle: "Nouvelle", en_cours: "En cours", resolue: "Résolue", faux_positif: "Faux positif",
  ouvert: "Ouvert", analyse: "Analyse", confine: "Confiné", clos: "Clos" };
const EVENEMENTS = { 4625: "Échec de connexion", 4720: "Compte créé", 4728: "Ajout à un groupe", 4732: "Ajout à un groupe local",
  4756: "Ajout à un groupe universel", 4740: "Compte verrouillé", 1102: "Journal Sécurité effacé", 104: "Journal effacé",
  4698: "Tâche planifiée créée", 7045: "Service installé", 1116: "Malware détecté", 1117: "Action antivirus",
  5001: "Protection temps réel désactivée", 4104: "Script PowerShell" };

// ================= Outils =================
function el(tag, classe, texte) {
  const e = document.createElement(tag);
  if (classe) e.className = classe;
  if (texte !== undefined && texte !== null) e.textContent = texte; // textContent = pas de XSS
  return e;
}

async function api(chemin, donnees, methode) {
  const rep = await fetch(chemin, {
    method: methode || (donnees ? "POST" : "GET"),
    headers: { "Content-Type": "application/json", "X-DocteurPC": "1" },
    body: donnees ? JSON.stringify(donnees) : undefined,
  });
  if (rep.status === 401 && !chemin.startsWith("/api/auth/")) { location.href = "/"; throw new Error("Connexion requise."); }
  const json = await rep.json().catch(() => ({}));
  if (!rep.ok) throw new Error(typeof json.detail === "string" ? json.detail : "Données invalides.");
  return json;
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("visible");
  clearTimeout(toast.minuteur);
  toast.minuteur = setTimeout(() => t.classList.remove("visible"), 2600);
}

function couleurScore(s) {
  if (s === null || s === undefined) return "var(--info)";
  return s >= 80 ? "var(--ok)" : s >= 50 ? "var(--moyen)" : "var(--critique)";
}
function dateFr(iso) {
  if (!iso) return "";
  return new Date(iso).toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function chargement(zone, texte) {
  const c = el("div", "chargement");
  c.append(el("div", "rond"), el("span", "", texte));
  zone.replaceChildren(c);
}
function pastilleGravite(g) {
  const s = el("span", "grav", NOMS[g] || g);
  s.style.setProperty("--g", `var(--${g})`);
  return s;
}
function pastilleStatut(s) { return el("span", "statut " + s, STATUTS[s] || s); }
function lienMitre(id) {
  const a = el("a", "mitre", id);
  a.href = `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
  a.target = "_blank"; a.rel = "noopener";
  a.onclick = (e) => e.stopPropagation();
  return a;
}
function cellule(contenu, classe) {
  const td = el("td", classe);
  if (contenu instanceof Node) td.append(contenu); else td.textContent = contenu ?? "";
  return td;
}
function ligneVide(tbody, colonnes, texte) {
  const tr = el("tr"), td = el("td", "vide", texte);
  td.colSpan = colonnes; tr.append(td); tbody.replaceChildren(tr);
}

// Mini Markdown sûr : on échappe tout le HTML d'abord, puis on ajoute gras, listes, code.
function markdown(texte) {
  const echappe = texte.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  let html = "";
  echappe.split(/```/).forEach((bloc, i) => {
    if (i % 2) { html += "<pre><code>" + bloc.replace(/^\w*\n/, "") + "</code></pre>"; return; }
    let liste = null;
    for (const ligne of bloc.split("\n")) {
      const puce = ligne.match(/^\s*[-*•]\s+(.*)/), num = ligne.match(/^\s*\d+[.)]\s+(.*)/);
      const type = puce ? "ul" : num ? "ol" : null;
      if (liste && type !== liste) { html += `</${liste}>`; liste = null; }
      if (type) { if (!liste) { html += `<${type}>`; liste = type; } html += "<li>" + enLigne((puce || num)[1]) + "</li>"; }
      else if (/^#{1,4}\s/.test(ligne)) html += "<h4>" + enLigne(ligne.replace(/^#+\s/, "")) + "</h4>";
      else if (ligne.trim()) html += "<p>" + enLigne(ligne) + "</p>";
    }
    if (liste) html += `</${liste}>`;
  });
  return html;
}
function enLigne(t) { return t.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>"); }

function telecharger(nom, contenu, type) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([contenu], { type }));
  a.download = nom; a.click();
  URL.revokeObjectURL(a.href);
}

// Onglets génériques
$$(".onglets").forEach((barre) => barre.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
  barre.querySelectorAll("button").forEach((x) => x.classList.toggle("actif", x === b));
  $$(`.onglet-contenu[data-groupe="${barre.dataset.groupe}"]`).forEach((c) => (c.hidden = c.dataset.onglet !== b.dataset.onglet));
  if (barre.dataset.groupe === "poste") chargerPoste(b.dataset.onglet);
})));

// Filtres de tableaux
$$(".recherche").forEach((champ) => champ.addEventListener("input", () => {
  const t = champ.value.toLowerCase();
  $$(`#${champ.dataset.table} tr`).forEach((tr) => (tr.hidden = t && !tr.textContent.toLowerCase().includes(t)));
}));

// Glisser-déposer un fichier dans une zone de texte
$$(".zone-depot[data-cible]").forEach((z) => {
  const cible = $("#" + z.dataset.cible);
  const lire = (f) => f && f.text().then((t) => { cible.value = t; cible.dataset.nom = f.name; toast(`Fichier « ${f.name} » chargé`); });
  z.addEventListener("dragover", (e) => { e.preventDefault(); z.classList.add("survol"); });
  z.addEventListener("dragleave", () => z.classList.remove("survol"));
  z.addEventListener("drop", (e) => { e.preventDefault(); z.classList.remove("survol"); lire(e.dataTransfer.files[0]); });
  z.querySelector("input[type=file]").addEventListener("change", (e) => lire(e.target.files[0]));
});

// ================= Navigation =================
const pages = {
  soc: [chargerSoc, "SOC / Vue d'ensemble"], alertes: [chargerAlertes, "SOC / Alertes"],
  incidents: [chargerIncidents, "SOC / Incidents"], journaux: [chargerJournaux, "SOC / Journaux"],
  poste: [() => chargerPoste(), "SOC / Surveillance du poste"], renseignement: [chargerTI, "SOC / Renseignement"],
  site: [null, "Audits / Site"], code: [null, "Audits / Code"], dependances: [null, "Audits / Dépendances"],
  historique: [chargerHistorique, "Audits / Historique"], assistant: [null, "Outils / Assistant IA"],
  motdepasse: [null, "Outils / Mot de passe"], diagnostic: [chargerDiagnostic, "Outils / Diagnostic PC"],
  reseau: [chargerReseau, "SOC / Réseau local"], reponse: [chargerReponse, "SOC / Réponse"],
  rapports: [chargerRapports, "SOC / Rapports PDF"], parametres: [chargerParametres, "Outils / Paramètres"],
};
function afficherPage() {
  let nom = location.hash.slice(1) || "soc";
  if (!pages[nom]) nom = "soc";
  $$(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + nom));
  $$("#nav a").forEach((a) => a.classList.toggle("actif", a.dataset.page === nom));
  $("#fil-ariane").textContent = pages[nom][1];
  $(".menu").classList.remove("ouvert");
  if (pages[nom][0]) pages[nom][0]();
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", afficherPage);
setInterval(() => ($("#horloge").textContent = new Date().toLocaleTimeString("fr-FR")), 1000);

// État du serveur, de l'IA et du renseignement
async function chargerEtat() {
  try {
    const e = await api("/api/etat");
    $("#etat-serveur").className = "voyant ok";
    $("#etat-ia").className = "voyant " + (e.ia.pret ? "ok" : "moyen");
    $("#etat-ia-texte").textContent = e.ia.pret ? `IA ${e.ia.modele}` : `IA non prête (${e.ia.fournisseur})`;
    $("#chat-modele").textContent = `${e.ia.fournisseur} · ${e.ia.modele}`;
    $("#etat-ti").className = "voyant " + (e.renseignement ? "ok" : "moyen");
    $("#etat-ti-texte").textContent = e.renseignement ? `${e.renseignement.toLocaleString("fr-FR")} IOC` : "IOC non chargés";
  } catch {
    $("#etat-serveur").className = "voyant ko";
  }
}
chargerEtat();
setInterval(chargerEtat, 60000);

let etatAuth = {};
async function chargerAuth() {
  etatAuth = await api("/api/auth/etat").catch(() => ({}));
  $("#etat-2fa").className = "voyant " + (etatAuth.deux_facteurs ? "ok" : "moyen");
  $("#etat-2fa-texte").textContent = etatAuth.deux_facteurs ? "2FA active" : "2FA désactivée";
  $("#bandeau-2fa").hidden = !!etatAuth.deux_facteurs;
}
chargerAuth();
$("#btn-menu").addEventListener("click", () => $(".menu").classList.toggle("ouvert"));
$("#btn-deconnexion").addEventListener("click", async () => { await api("/api/auth/deconnexion", {}); location.href = "/"; });

// Bouton à deux clics : le premier demande confirmation, le second agit
function boutonConfirme(texte, classe, action) {
  const b = el("button", classe || "bouton-fantome bouton-petit", texte);
  b.onclick = async (e) => {
    e.stopPropagation();
    if (!b.dataset.confirme) {
      b.dataset.confirme = 1; b.textContent = "Confirmer ?"; b.classList.add("confirmer");
      setTimeout(() => { delete b.dataset.confirme; b.textContent = texte; b.classList.remove("confirmer"); }, 4000);
      return;
    }
    b.disabled = true;
    try { await action(); } catch (err) { toast(err.message); }
    b.disabled = false; delete b.dataset.confirme; b.textContent = texte; b.classList.remove("confirmer");
  };
  return b;
}
async function bloquerIP(ip) { const r = await api("/api/reponse/bloquer-ip", { ip }); toast(r.message); }
async function arreterPid(pid) { const r = await api("/api/reponse/arreter", { pid }); toast(r.message); }
function premiereIpPublique(texte) {
  for (const m of (texte || "").matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
    const [a, b] = m[1].split(".").map(Number);
    if (!(a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || a === 0)) return m[1];
  }
  return null;
}

// ================= Vue d'ensemble SOC =================
async function chargerSoc() {
  let r;
  try { r = await api("/api/soc/resume"); } catch { return; }
  const o = r.ouvertes;
  $("#kpi-ouvertes").textContent = r.total_ouvertes;
  $("#kpi-critiques").textContent = o.critique || 0;
  $("#kpi-incidents").textContent = r.incidents_ouverts;
  $("#badge-alertes").textContent = r.total_ouvertes || "";
  $("#badge-incidents").textContent = r.incidents_ouverts || "";
  api("/api/ti/etat").then((t) => ($("#kpi-ioc").textContent = t.total.toLocaleString("fr-FR"))).catch(() => {});
  const mg = $("#kpi-gravites");
  mg.replaceChildren();
  for (const g of ORDRE) if (o[g]) { const d = el("div"); d.style.flex = o[g]; d.style.background = `var(--${g})`; mg.append(d); }

  // Niveau de menace
  const [niveau, couleur, texte] = o.critique ? ["CRITIQUE", "critique", "Des alertes critiques attendent une action."]
    : o.eleve ? ["ÉLEVÉ", "eleve", "Des alertes importantes sont ouvertes."]
    : o.moyen ? ["MODÉRÉ", "moyen", "Quelques points à vérifier."]
    : ["FAIBLE", "ok", "Aucune alerte importante ouverte."];
  const n = $("#niveau-menace");
  n.style.setProperty("--g", `var(--${couleur})`);
  n.querySelector("b").textContent = niveau;
  n.querySelector(".niveau-texte").textContent = texte;

  const da = r.derniere_analyse;
  $("#derniere-analyse").textContent = da
    ? `Dernière analyse : ${dateFr(da.date)} (${da.duree} s, ${da.nouvelles} nouvelle(s) alerte(s)). Analyse automatique toutes les 30 min.`
    : "Aucune analyse encore. Lance la première !";

  graphJours($("#graph-jours"), r.par_jour);
  const gt = $("#graph-tactiques");
  gt.replaceChildren();
  if (!r.tactiques.length) gt.append(el("p", "vide", "Pas encore de données."));
  const max = Math.max(1, ...r.tactiques.map((t) => t[1]));
  for (const [nom, nb] of r.tactiques) {
    const l = el("div", "barre-h"), f = el("div", "fond"), b = el("div");
    b.style.width = (nb / max) * 100 + "%";
    f.append(b);
    l.append(el("span", "", nom), f, el("b", "", nb));
    gt.append(l);
  }

  const flux = $("#flux");
  flux.replaceChildren();
  if (!r.recentes.length) flux.append(el("li", "vide", "Aucune alerte pour l'instant."));
  for (const a of r.recentes) {
    const li = el("li");
    li.append(pastilleGravite(a.gravite), el("span", "titre", a.titre), el("span", "petit", dateFr(a.date)));
    li.onclick = () => ouvrirAlerte(a.id);
    flux.append(li);
  }

  const cap = $("#capteurs");
  cap.replaceChildren();
  const capteurs = da ? da.resume : { "Journaux Windows": {}, Processus: {}, "Réseau": {}, "Démarrage": {}, Protections: {} };
  for (const [nom, info] of Object.entries(capteurs)) {
    const li = el("li");
    const erreurs = info.erreurs || [];
    const v = el("span", "voyant " + (!da ? "" : erreurs.length ? "moyen" : "ok"));
    const d = el("div", "nom");
    d.append(el("span", "", nom));
    const details = da ? [info.evenements !== undefined ? `${info.evenements} événements lus` : "", `${info.alertes ?? 0} détection(s)`, ...erreurs].filter(Boolean)
      : ["en attente d'analyse"];
    d.append(el("small", "", details.join(" · ")));
    li.append(v, d);
    cap.append(li);
  }
}

function graphJours(zone, donnees) {
  zone.replaceChildren();
  const jours = [];
  for (let i = 13; i >= 0; i--) { const d = new Date(); d.setDate(d.getDate() - i); jours.push(d.toISOString().slice(0, 10)); }
  const parJour = Object.fromEntries(jours.map((j) => [j, {}]));
  for (const d of donnees) if (parJour[d.jour]) parJour[d.jour][d.gravite] = d.n;
  const totaux = jours.map((j) => Object.values(parJour[j]).reduce((a, b) => a + b, 0));
  const max = Math.max(4, ...totaux);
  const L = 700, H = 200, bas = 22, larg = (L - 30) / 14;
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${L} ${H}`);
  const attr = (e, o) => Object.entries(o).forEach(([k, v]) => e.setAttribute(k, v));
  for (const f of [0, 0.5, 1]) {
    const y = (H - bas) * (1 - f) + 2;
    const l = document.createElementNS(NS, "line");
    attr(l, { x1: 26, x2: L, y1: y, y2: y, stroke: "var(--line)", "stroke-dasharray": "2 4" });
    const t = document.createElementNS(NS, "text");
    attr(t, { x: 0, y: y + 4, fill: "var(--mut)", "font-size": 10, "font-family": "JetBrains Mono" });
    t.textContent = Math.round(max * f);
    svg.append(l, t);
  }
  jours.forEach((j, i) => {
    let y = H - bas;
    const x = 30 + i * larg + larg * 0.18;
    for (const g of [...ORDRE].reverse()) {
      const n = parJour[j][g];
      if (!n) continue;
      const h = (n / max) * (H - bas - 4);
      y -= h;
      const r = document.createElementNS(NS, "rect");
      attr(r, { x, y, width: larg * 0.64, height: h, fill: `var(--${g})`, rx: 1.5 });
      const ti = document.createElementNS(NS, "title");
      ti.textContent = `${j} · ${NOMS[g]} : ${n}`;
      r.append(ti);
      svg.append(r);
    }
    const t = document.createElementNS(NS, "text");
    attr(t, { x: x + larg * 0.32, y: H - 6, fill: "var(--mut)", "font-size": 10, "text-anchor": "middle", "font-family": "JetBrains Mono" });
    t.textContent = j.slice(8);
    svg.append(t);
  });
  zone.append(svg);
}

$("#btn-analyse").addEventListener("click", async (ev) => {
  const b = ev.currentTarget;
  b.disabled = true;
  b.lastChild.textContent = " Analyse en cours…";
  try {
    const r = await api("/api/soc/analyse", {});
    toast(`Analyse terminée : ${r.nouvelles} nouvelle(s) alerte(s)`);
    chargerSoc();
  } catch (e) { toast(e.message); }
  b.disabled = false;
  b.lastChild.textContent = " Lancer une analyse";
});

// ================= Alertes =================
let alertesCache = [];
const selection = new Set();

async function chargerAlertes() {
  const p = new URLSearchParams();
  if ($("#f-statut").value) p.set("statut", $("#f-statut").value);
  if ($("#f-gravite").value) p.set("gravite", $("#f-gravite").value);
  try { alertesCache = await api("/api/soc/alertes?" + p); } catch { alertesCache = []; }
  selection.clear();
  dessinerAlertes();
}

function dessinerAlertes() {
  const tb = $("#table-alertes");
  const t = $("#f-texte").value.toLowerCase();
  const visibles = alertesCache.filter((a) => !t || `${a.titre} ${a.detail} ${a.source} ${a.mitre}`.toLowerCase().includes(t));
  if (!visibles.length) { ligneVide(tb, 7, "Aucune alerte. Lance une analyse depuis la vue d'ensemble."); majSelection(); return; }
  tb.replaceChildren();
  for (const a of visibles) {
    const tr = el("tr", "cliquable");
    const cb = el("input"); cb.type = "checkbox"; cb.checked = selection.has(a.id);
    cb.onclick = (e) => { e.stopPropagation(); cb.checked ? selection.add(a.id) : selection.delete(a.id); majSelection(); };
    const titre = el("div");
    titre.append(el("div", "", a.titre), el("div", "petit coupe", a.occurrences > 1 ? `${a.detail} · vu ${a.occurrences}×` : a.detail));
    tr.append(cellule(cb), cellule(pastilleGravite(a.gravite)), cellule(titre, "coupe"), cellule(a.source, "petit"),
      cellule(lienMitre(a.mitre)), cellule(pastilleStatut(a.statut)), cellule(dateFr(a.date), "date"));
    tr.onclick = () => ouvrirAlerte(a.id);
    tb.append(tr);
  }
  majSelection();
}

function majSelection() {
  $("#nb-selection").textContent = `${selection.size} sélectionnée${selection.size > 1 ? "s" : ""}`;
  $("#actions-lot").classList.toggle("actif", selection.size > 0);
}
["#f-statut", "#f-gravite"].forEach((s) => $(s).addEventListener("change", chargerAlertes));
$("#f-texte").addEventListener("input", dessinerAlertes);
$("#tout-cocher").addEventListener("change", (e) => {
  $$("#table-alertes input[type=checkbox]").forEach((cb, i) => { cb.checked = e.target.checked; });
  selection.clear();
  if (e.target.checked) alertesCache.forEach((a) => selection.add(a.id));
  majSelection();
});
$$("#actions-lot [data-statut]").forEach((b) => b.addEventListener("click", async () => {
  await api("/api/soc/alertes/statut", { ids: [...selection], statut: b.dataset.statut });
  toast(`${selection.size} alerte(s) : ${STATUTS[b.dataset.statut]}`);
  chargerAlertes(); chargerSoc();
}));
$("#btn-creer-incident").addEventListener("click", async () => {
  const choisies = alertesCache.filter((a) => selection.has(a.id));
  const pire = ORDRE.find((g) => choisies.some((a) => a.gravite === g)) || "moyen";
  const titre = prompt("Titre de l'incident :", choisies[0] ? choisies[0].titre : "Nouvel incident");
  if (!titre) return;
  const { id } = await api("/api/soc/incidents", { titre, gravite: pire === "info" ? "faible" : pire, alertes: [...selection] });
  toast("Incident créé");
  location.hash = "incidents";
  setTimeout(() => ouvrirIncident(id), 100);
});

// Tiroir de détail d'une alerte
function fermerTiroir() { $("#tiroir").hidden = true; $("#voile").hidden = true; }
$("#voile").addEventListener("click", fermerTiroir);
document.addEventListener("keydown", (e) => e.key === "Escape" && fermerTiroir());

async function ouvrirAlerte(id) {
  const t = $("#tiroir");
  t.hidden = false; $("#voile").hidden = false;
  chargement(t, "Chargement…");
  let a;
  try { a = await api(`/api/soc/alertes/${id}`); } catch (e) { t.replaceChildren(el("p", "erreur-txt", e.message)); return; }
  t.replaceChildren();
  const fermer = el("button", "bouton-fantome bouton-petit fermer", "✕ Fermer");
  fermer.onclick = fermerTiroir;
  t.append(fermer, pastilleGravite(a.gravite), el("h2", "", a.titre));
  const champ = (label, contenu) => { const c = el("div", "champ"); c.append(el("span", "", label)); c.append(contenu instanceof Node ? contenu : el("div", "", contenu)); t.append(c); };
  const meta = el("div", "controles");
  meta.append(pastilleStatut(a.statut), lienMitre(a.mitre), el("span", "petit", `${a.technique} · ${a.tactique}`));
  t.append(meta);
  champ("Détail", a.detail);
  champ("Source", `${a.source} · première fois ${dateFr(a.date)} · dernière ${dateFr(a.derniere_vue)} · ${a.occurrences}×`);
  champ("Que faire ?", el("div", "reco", a.recommandation));
  if (a.preuves && a.preuves.length) champ("Preuves", el("pre", "preuves", JSON.stringify(a.preuves, null, 2)));
  const actions = el("div", "controles");
  for (const s of ["en_cours", "resolue", "faux_positif"]) {
    const b = el("button", "bouton-fantome bouton-petit", STATUTS[s]);
    b.onclick = async () => { await api("/api/soc/alertes/statut", { ids: [a.id], statut: s }); toast("Statut mis à jour"); fermerTiroir(); chargerAlertes(); chargerSoc(); };
    actions.append(b);
  }
  const ipAlerte = premiereIpPublique(`${a.titre} ${a.detail}`);
  if (ipAlerte) actions.append(boutonConfirme(`⛔ Bloquer ${ipAlerte}`, "bouton-fantome bouton-petit", () => bloquerIP(ipAlerte)));
  const bIa = el("button", "bouton bouton-petit", "✦ Analyser avec l'IA");
  const zoneIa = el("div");
  bIa.onclick = async () => {
    bIa.disabled = true; chargement(zoneIa, "L'IA réfléchit (l'IA locale peut prendre jusqu'à une minute)…");
    try { const r = await api(`/api/soc/alertes/${a.id}/ia`, {}); const d = el("div", "reponse-ia"); d.innerHTML = markdown(r.reponse); zoneIa.replaceChildren(d); }
    catch (e) { zoneIa.replaceChildren(el("p", "erreur-txt", e.message)); }
    bIa.disabled = false;
  };
  actions.append(bIa);
  t.append(actions, zoneIa);
}

// ================= Incidents =================
let incidentActif = null;
async function chargerIncidents() {
  const zone = $("#liste-incidents");
  let liste = [];
  try { liste = await api("/api/soc/incidents"); } catch {}
  zone.replaceChildren();
  if (!liste.length) zone.append(el("p", "vide", "Aucun incident. Crée-en un depuis les alertes."));
  for (const i of liste) {
    const c = el("div", "incident" + (i.id === incidentActif ? " actif" : ""));
    c.style.setProperty("--g", `var(--${i.gravite})`);
    const meta = el("div", "meta");
    meta.append(el("span", "", `INC-${String(i.id).padStart(4, "0")}`), pastilleStatut(i.statut), el("span", "", `${i.nb_alertes} alerte(s)`));
    c.append(meta, el("b", "", i.titre), el("div", "petit", `Mis à jour ${dateFr(i.date_maj)}`));
    c.onclick = () => ouvrirIncident(i.id);
    zone.append(c);
  }
  if (incidentActif) ouvrirIncident(incidentActif, false);
}

async function ouvrirIncident(id, rechargerListe = true) {
  incidentActif = id;
  const z = $("#detail-incident");
  let i;
  try { i = await api(`/api/soc/incidents/${id}`); } catch (e) { z.replaceChildren(el("p", "erreur-txt", e.message)); return; }
  if (rechargerListe) $$(".incident").forEach((c, k) => {});
  z.replaceChildren();
  z.append(el("p", "surtitre", `INC-${String(i.id).padStart(4, "0")} · créé le ${dateFr(i.date_creation)}`), el("h2", "", i.titre));
  z.querySelector("h2").style.cssText = "font:600 20px Inter;text-transform:none;letter-spacing:0;color:var(--ink)";
  if (i.description) z.append(el("p", "aide", i.description));

  const ctrl = el("div", "controles");
  const selStatut = el("select");
  for (const s of ["ouvert", "analyse", "confine", "clos"]) { const o = el("option", "", STATUTS[s]); o.value = s; o.selected = s === i.statut; selStatut.append(o); }
  selStatut.onchange = async () => { await api(`/api/soc/incidents/${id}`, { statut: selStatut.value }, "PATCH"); toast("Statut mis à jour"); chargerIncidents(); chargerSoc(); };
  const selGrav = el("select");
  for (const g of ORDRE.slice(0, 4)) { const o = el("option", "", NOMS[g]); o.value = g; o.selected = g === i.gravite; selGrav.append(o); }
  selGrav.onchange = async () => { await api(`/api/soc/incidents/${id}`, { gravite: selGrav.value }, "PATCH"); chargerIncidents(); };
  const bIa = el("button", "bouton bouton-petit", "✦ Plan de réponse par l'IA");
  bIa.onclick = async () => {
    bIa.disabled = true; bIa.textContent = "L'IA rédige le plan…";
    try { await api(`/api/soc/incidents/${id}/ia`, {}); ouvrirIncident(id); } catch (e) { toast(e.message); bIa.disabled = false; bIa.textContent = "✦ Plan de réponse par l'IA"; }
  };
  ctrl.append(el("span", "petit", "Statut"), selStatut, el("span", "petit", "Gravité"), selGrav, bIa);
  z.append(ctrl);

  z.append(el("h3", "", `Alertes liées (${i.alertes.length})`));
  if (!i.alertes.length) z.append(el("p", "petit", "Aucune alerte liée."));
  const tb = el("tbody");
  for (const a of i.alertes) {
    const tr = el("tr", "cliquable");
    tr.append(cellule(pastilleGravite(a.gravite)), cellule(a.titre, "coupe"), cellule(lienMitre(a.mitre)));
    tr.onclick = () => ouvrirAlerte(a.id);
    tb.append(tr);
  }
  const table = el("table", "tableau"); table.append(tb); z.append(table);

  z.append(el("h3", "", "Chronologie"));
  const ul = el("ul", "chrono");
  for (const n of i.notes) {
    const li = el("li", n.type);
    const quoi = el("div", "quoi");
    if (n.type === "ia") { quoi.classList.add("reponse-ia"); quoi.innerHTML = markdown(n.texte); } else quoi.textContent = n.texte;
    li.append(el("div", "quand", `${dateFr(n.date)} · ${n.type === "ia" ? "Assistant IA" : n.type === "systeme" ? "Système" : "Note"}`), quoi);
    ul.append(li);
  }
  z.append(ul);
  const f = el("form", "formulaire ligne");
  const champ = el("input"); champ.type = "text"; champ.placeholder = "Ajouter une note (action faite, constat…)"; champ.required = true;
  const ok = el("button", "bouton", "Ajouter"); ok.type = "submit";
  f.append(champ, ok);
  f.onsubmit = async (e) => { e.preventDefault(); await api(`/api/soc/incidents/${id}/notes`, { texte: champ.value }); ouvrirIncident(id); };
  z.append(f);
  $$(".incident").forEach((c) => c.classList.remove("actif"));
}

$("#btn-nouvel-incident").addEventListener("click", async () => {
  const titre = prompt("Titre de l'incident :");
  if (!titre) return;
  const { id } = await api("/api/soc/incidents", { titre, gravite: "moyen", alertes: [] });
  await chargerIncidents();
  ouvrirIncident(id);
});

// ================= Journaux =================
async function chargerJournaux() {
  const tb = $("#table-journaux");
  ligneVide(tb, 4, "Lecture des journaux Windows…");
  try {
    const r = await api(`/api/soc/journaux?heures=${$("#j-heures").value}`);
    const err = $("#j-erreurs");
    err.replaceChildren(...r.erreurs.map((e) => el("p", "info-txt", e)));
    if (!r.evenements.length) { ligneVide(tb, 4, "Aucun événement important sur cette période. 👍"); return; }
    tb.replaceChildren();
    for (const ev of r.evenements) {
      const d = ev.donnees;
      const resume = Object.entries(d).filter(([k, v]) => v && v !== "-" && !k.endsWith("Sid") && k !== "ScriptBlockText")
        .slice(0, 5).map(([k, v]) => `${k}=${v}`).join("  ");
      const tr = el("tr");
      tr.append(cellule(ev.date, "date"), cellule(ev.id, "mono"), cellule(EVENEMENTS[ev.id] || ev.journal), cellule(resume, "coupe mono"));
      tb.append(tr);
    }
  } catch (e) { ligneVide(tb, 4, e.message); }
}
$("#j-charger").addEventListener("click", chargerJournaux);
$("#j-heures").addEventListener("change", chargerJournaux);

$("#form-logs").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const zone = $("#resultat-logs");
  chargement(zone, "Analyse des logs…");
  try {
    const r = await api("/api/soc/logs", { contenu: $("#logs").value, nom: $("#logs").dataset.nom || "logs collés" });
    const c = el("div", "carte rapport");
    c.append(el("h2", "", "Résultat"),
      el("p", "", `${r.lignes} lignes, ${r.reconnues} reconnues (format ${r.type}). ${r.alertes.length} détection(s), dont ${r.nouvelles} nouvelle(s) alerte(s) ajoutée(s).`));
    for (const a of r.alertes) {
      const d = el("div", "constat");
      d.style.setProperty("--g", `var(--${a.gravite})`);
      const h = el("h4"); h.append(el("span", "badge", NOMS[a.gravite]), el("span", "", a.titre), lienMitre(a.mitre));
      d.append(h, el("p", "", a.detail), el("p", "remede", a.recommandation));
      c.append(d);
    }
    if (r.top_ip.length) {
      c.append(el("h3", "", "Adresses IP les plus actives"));
      const tb = el("tbody");
      for (const [ip, n] of r.top_ip) {
        const tr = el("tr");
        const b = el("button", "bouton-fantome bouton-petit", "Vérifier l'IOC");
        b.onclick = () => { location.hash = "renseignement"; $("#ioc").value = ip; $("#form-ioc").requestSubmit(); };
        tr.append(cellule(ip, "mono"), cellule(`${n} lignes`), cellule(b));
        tb.append(tr);
      }
      const t = el("table", "tableau"); t.append(tb); c.append(t);
    }
    zone.replaceChildren(c);
  } catch (e) { zone.replaceChildren(el("p", "erreur-txt", e.message)); }
});

// ================= Surveillance du poste =================
let ongletPoste = "protections";
async function chargerPoste(onglet) {
  ongletPoste = onglet || ongletPoste;
  try {
    if (ongletPoste === "protections") await chargerProtections();
    if (ongletPoste === "processus") {
      const tb = $("#table-processus"); ligneVide(tb, 5, "Chargement…");
      const r = await api("/api/soc/processus");
      tb.replaceChildren();
      for (const p of r.processus) {
        const tr = el("tr", p.drapeaux.length ? "suspect" : "");
        if (p.drapeaux.length) tr.title = p.drapeaux.join(", ");
        const stop = boutonConfirme("Arrêter", "bouton-fantome bouton-petit bouton-danger", async () => { await arreterPid(p.pid); tr.remove(); });
        tr.append(cellule(p.pid, "mono"), cellule(p.nom), cellule(p.chemin, "coupe mono"), cellule(p.utilisateur, "petit"), cellule(`${p.ram_mo} Mo`, "mono"), cellule(stop));
        tb.append(tr);
      }
    }
    if (ongletPoste === "reseau") {
      const tb = $("#table-reseau"); ligneVide(tb, 4, "Chargement…");
      const r = await api("/api/soc/reseau");
      $("#reseau-erreur").replaceChildren(...(r.erreur ? [el("p", "info-txt", r.erreur)] : []));
      tb.replaceChildren();
      for (const c of r.connexions) {
        const grave = c.drapeaux.includes("CONNEXION_MALVEILLANTE") || c.drapeaux.includes("PORT_SUSPECT");
        const tr = el("tr", grave ? "suspect" : c.drapeaux.length ? "suspect-moyen" : "");
        if (c.drapeaux.length) tr.title = c.drapeaux.join(", ");
        const ipD = premiereIpPublique(c.distant);
        tr.append(cellule(c.programme), cellule(c.local, "mono"), cellule(c.distant || "—", "mono"), cellule(c.etat, "petit"),
          cellule(ipD ? boutonConfirme("Bloquer", "bouton-fantome bouton-petit bouton-danger", () => bloquerIP(ipD)) : ""));
        tb.append(tr);
      }
    }
    if (ongletPoste === "demarrage") {
      const tb = $("#table-demarrage"); ligneVide(tb, 3, "Chargement…");
      const r = await api("/api/soc/demarrage");
      if (!r.entrees.length) { ligneVide(tb, 3, "Aucun programme au démarrage (ou système non Windows)."); return; }
      tb.replaceChildren();
      for (const e of r.entrees) {
        const tr = el("tr", e.drapeaux.length ? "suspect" : "");
        tr.append(cellule(e.nom), cellule(e.commande, "coupe mono"), cellule(e.emplacement, "petit"));
        tb.append(tr);
      }
    }
  } catch (e) { toast(e.message); }
}
$("#poste-actualiser").addEventListener("click", () => chargerPoste());

async function chargerProtections() {
  const z = $("#poste-protections");
  chargement(z, "Lecture de l'état de l'antivirus et du pare-feu…");
  const r = await api("/api/soc/protections");
  if (!r.disponible) { z.replaceChildren(el("p", "info-txt", "Disponible seulement sous Windows.")); return; }
  const g = el("div", "grille-diag");
  const tuile = (titre, ok, valeur, detail) => {
    const t = el("div", "tuile etat-protection");
    const b = el("b", "", valeur);
    b.style.color = ok ? "var(--ok)" : "var(--critique)";
    t.append(el("span", "", titre), b, el("small", "", detail));
    return t;
  };
  const av = r.antivirus;
  const autres = r.autres_antivirus || [];
  for (const a of autres) g.append(tuile(`Antivirus · ${a.nom}`, a.actif, a.actif ? "ACTIF" : "INACTIF", "Antivirus déclaré à Windows"));
  const remplace = autres.some((a) => a.actif);
  if (av && !(remplace && !av.AntivirusEnabled)) {
    g.append(tuile("Antivirus (Defender)", av.AntivirusEnabled, av.AntivirusEnabled ? "ACTIF" : "INACTIF", `Version ${av.AntivirusSignatureVersion || "?"}`));
    g.append(tuile("Protection temps réel", av.RealTimeProtectionEnabled, av.RealTimeProtectionEnabled ? "ACTIVE" : "COUPÉE", "Surveille les fichiers en continu"));
    const age = av.AntivirusSignatureAge;
    g.append(tuile("Définitions de virus", age !== undefined && age <= 7, age === undefined || age >= 65535 ? "inconnu" : `${age} jour(s)`, "Âge des dernières définitions"));
  } else if (remplace) {
    const t = tuile("Windows Defender", true, "REMPLACÉ", "Un autre antivirus protège le PC : c'est normal");
    t.querySelector("b").style.color = "var(--mut)";
    g.append(t);
  } else if (!av) g.append(tuile("Antivirus", false, "INCONNU", "Impossible de lire l'état de l'antivirus"));
  for (const p of r.parefeu) g.append(tuile(`Pare-feu · ${p.profil}`, p.actif, p.actif ? "ACTIF" : "DÉSACTIVÉ", "Filtre les connexions entrantes"));
  z.replaceChildren(g);
  if (r.alertes.length) z.append(el("p", "erreur-txt", `${r.alertes.length} problème(s) de protection : ils apparaissent dans les alertes après une analyse.`));
}

// ================= Réseau local =================
function dessinerAppareils(liste) {
  const tb = $("#table-appareils");
  if (!liste.length) { ligneVide(tb, 7, "Aucun appareil encore. Clique sur « Scanner mon réseau »."); return; }
  tb.replaceChildren();
  for (const a of liste) {
    const tr = el("tr", a.approuve ? "" : "suspect-moyen");
    const etat = el("span", "statut " + (a.approuve ? "resolue" : "en_cours"), a.approuve ? "Approuvé" : "Inconnu");
    const nom = el("div", "appareil-nom");
    const champ = el("input"); champ.type = "text"; champ.value = a.surnom || ""; champ.placeholder = a.nom_reseau || "Donne-lui un nom…";
    champ.onchange = () => api(`/api/reseau-local/appareils/${a.mac}`, { surnom: champ.value }, "PATCH").then(() => toast("Nom enregistré"));
    nom.append(champ);
    if (a.nom_reseau) nom.append(el("small", "petit", a.nom_reseau));
    const act = el("td");
    const bApp = el("button", "bouton-fantome bouton-petit", a.approuve ? "Retirer" : "✓ Approuver");
    bApp.onclick = async () => { await api(`/api/reseau-local/appareils/${a.mac}`, { approuve: !a.approuve }, "PATCH"); chargerReseau(); };
    act.append(bApp, boutonConfirme("Oublier", "bouton-fantome bouton-petit bouton-danger", async () => { await api(`/api/reseau-local/appareils/${a.mac}`, null, "DELETE"); chargerReseau(); }));
    tr.append(cellule(etat), cellule(nom), cellule(a.ip, "mono"), cellule(a.mac, "mono"), cellule(a.fabricant, "petit"), cellule(dateFr(a.dernier_vu), "date"), act);
    tb.append(tr);
  }
}
async function chargerReseau() {
  try {
    const r = await api("/api/reseau-local/appareils");
    $("#reseau-infos").textContent = r.reseaux.map((x) => `${x.interface} : ${x.reseau} (ce PC = ${x.ip})`).join(" · ");
    dessinerAppareils(r.appareils);
  } catch (e) { toast(e.message); }
}
$("#btn-scan-reseau").addEventListener("click", async (ev) => {
  const b = ev.currentTarget; b.disabled = true; b.textContent = "Scan en cours (≈ 15 s)…";
  try {
    const r = await api("/api/reseau-local/scan", {});
    if (r.infos.erreur) toast(r.infos.erreur);
    else toast(`${r.infos.nb_trouves} appareil(s) trouvé(s), ${r.infos.nouvelles_alertes} nouvelle(s) alerte(s)`);
    dessinerAppareils(r.appareils);
  } catch (e) { toast(e.message); }
  b.disabled = false; b.textContent = "⌬ Scanner mon réseau";
});

// ================= Réponse =================
const NOMS_ACTIONS = { bloquer_ip: "Blocage IP", debloquer_ip: "Déblocage IP", arreter_processus: "Arrêt processus" };
async function chargerReponse() {
  try {
    const r = await api("/api/reponse/journal");
    const lb = $("#liste-bloquees");
    lb.replaceChildren();
    if (!r.bloquees.length) lb.append(el("p", "petit", "Aucune IP bloquée."));
    const tb = el("tbody");
    for (const b of r.bloquees) {
      const tr = el("tr");
      tr.append(cellule(b.ip, "mono"), cellule(dateFr(b.date), "date"),
        cellule(boutonConfirme("Débloquer", "bouton-fantome bouton-petit", async () => { const x = await api("/api/reponse/debloquer-ip", { ip: b.ip }); toast(x.message); chargerReponse(); })));
      tb.append(tr);
    }
    if (r.bloquees.length) { const t = el("table", "tableau"); t.append(tb); lb.append(t); }
    const ja = $("#journal-actions");
    ja.replaceChildren();
    if (!r.actions.length) { ja.append(el("p", "petit", "Aucune action pour l'instant.")); return; }
    const tb2 = el("tbody");
    for (const a of r.actions) {
      const tr = el("tr");
      const res = el("span", "", a.resultat); res.style.color = a.ok ? "var(--ok)" : "var(--critique)";
      tr.append(cellule(dateFr(a.date), "date"), cellule(NOMS_ACTIONS[a.type] || a.type), cellule(a.cible, "mono"), cellule(res));
      tb2.append(tr);
    }
    const t2 = el("table", "tableau"); t2.append(tb2); ja.append(t2);
  } catch (e) { toast(e.message); }
}
$("#form-bloquer").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try { await bloquerIP($("#ip-bloquer").value); $("#ip-bloquer").value = ""; } catch (e) { toast(e.message); }
  chargerReponse();
});

// ================= Rapports PDF =================
async function chargerRapports() {
  const tb = $("#table-rapports");
  const liste = await api("/api/rapports").catch(() => []);
  if (!liste.length) { ligneVide(tb, 4, "Aucun rapport encore. Le premier sera créé automatiquement après une semaine, ou clique sur « Générer maintenant »."); return; }
  tb.replaceChildren();
  for (const r of liste) {
    const a = el("a", "bouton-fantome bouton-petit", "⤓ Ouvrir le PDF");
    a.href = `/api/rapports/${encodeURIComponent(r.fichier)}`; a.target = "_blank";
    const tr = el("tr");
    tr.append(cellule(dateFr(r.date), "date"), cellule(`${dateFr(r.debut)} → ${dateFr(r.fin)}`, "petit"), cellule(r.fichier, "mono"), cellule(a));
    tb.append(tr);
  }
}
$("#btn-rapport").addEventListener("click", async (ev) => {
  const b = ev.currentTarget; b.disabled = true;
  try { await api("/api/rapports", {}); toast("Rapport créé"); chargerRapports(); } catch (e) { toast(e.message); }
  b.disabled = false;
});

// ================= Paramètres et accès mobile =================
async function chargerParametres() {
  await chargerAuth();
  const z = $("#zone-2fa");
  z.replaceChildren();
  if (etatAuth.deux_facteurs) {
    z.append(el("p", "ok-txt", "✓ La double authentification est active. Un code de ton téléphone est demandé à chaque connexion."));
  } else {
    z.append(el("p", "aide", "Installe une appli gratuite comme Google Authenticator ou Microsoft Authenticator sur ton téléphone, puis :"));
    const b = el("button", "bouton", "Activer la double authentification");
    b.onclick = async () => {
      try {
        const r = await api("/api/auth/2fa/preparer", {});
        const etapes = el("ol", "etapes");
        etapes.append(el("li", "", "Dans l'appli, appuie sur « + » puis « Scanner un QR code »."), el("li", "", "Scanne ce code :"));
        const qr = el("div", "qr"); qr.innerHTML = r.qr_svg; // SVG généré par notre serveur
        const cle = el("p", "petit mono", `Ou saisis la clé : ${r.secret}`);
        const f = el("form", "formulaire ligne");
        const champ = el("input"); champ.type = "text"; champ.inputMode = "numeric"; champ.maxLength = 6; champ.placeholder = "Code à 6 chiffres"; champ.required = true;
        const ok = el("button", "bouton", "Valider"); ok.type = "submit";
        f.append(champ, ok);
        f.onsubmit = async (e) => {
          e.preventDefault();
          try { await api("/api/auth/2fa/activer", { code: champ.value }); toast("Double authentification activée !"); chargerParametres(); }
          catch (err) { toast(err.message); }
        };
        z.replaceChildren(etapes, qr, cle, el("p", "aide", "3. Tape le code à 6 chiffres affiché par l'appli :"), f);
      } catch (e) { toast(e.message); }
    };
    z.append(b);
  }
  const m = $("#zone-mobile");
  try {
    const a = await api("/api/acces");
    m.replaceChildren();
    if (!a.deux_facteurs) { m.append(el("p", "info-txt", "Active d'abord la double authentification : sans elle, l'accès depuis un autre appareil est refusé.")); return; }
    if (!a.ecoute_reseau) {
      m.append(el("p", "aide", "Le serveur n'accepte pour l'instant que ce PC. Pour l'ouvrir à ton Wi-Fi, arrête-le (Ctrl+C) puis relance-le avec :"),
        el("pre", "preuves", "uvicorn backend.main:app --host 0.0.0.0"),
        el("p", "petit", "Windows demandera d'autoriser Python dans le pare-feu : coche seulement « Réseaux privés »."));
      return;
    }
    m.append(el("p", "aide", "Ton téléphone doit être sur le même Wi-Fi. Scanne ce code avec l'appareil photo :"));
    if (a.qr_svg) { const qr = el("div", "qr"); qr.innerHTML = a.qr_svg; m.append(qr); }
    for (const u of a.adresses) m.append(el("p", "mono", u));
  } catch (e) { m.replaceChildren(el("p", "erreur-txt", e.message)); }
}
$("#form-mdp-change").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try { await api("/api/auth/mdp", { ancien: $("#mdp-ancien").value, nouveau: $("#mdp-nouveau").value }); toast("Mot de passe changé : reconnecte-toi"); setTimeout(() => (location.href = "/"), 1500); }
  catch (e) { toast(e.message); }
});

// ================= Renseignement =================
async function chargerTI() {
  const z = $("#ti-sources");
  try {
    const t = await api("/api/ti/etat");
    z.replaceChildren();
    if (!Object.keys(t.sources).length && !Object.keys(t.erreurs || {}).length) { z.append(el("p", "info-txt", "Listes pas encore téléchargées : clique sur « Mettre à jour les listes ».")); return; }
    const tb = el("tbody");
    for (const [nom, s] of Object.entries(t.sources)) {
      const a = el("a", "", nom); a.href = s.url; a.target = "_blank"; a.rel = "noopener";
      const tr = el("tr");
      tr.append(cellule(a), cellule(s.type, "petit"), cellule(s.nombre.toLocaleString("fr-FR"), "mono"), cellule(dateFr(s.maj), "date"));
      tb.append(tr);
    }
    const table = el("table", "tableau"); table.append(tb);
    z.append(table, el("p", "petit", `Total : ${t.total.toLocaleString("fr-FR")} indicateurs.`));
    for (const [nom, err] of Object.entries(t.erreurs || {})) z.append(el("p", "info-txt", `${nom} : ${err}`));
  } catch (e) { z.replaceChildren(el("p", "erreur-txt", e.message)); }
}
$("#ti-maj").addEventListener("click", async (ev) => {
  const b = ev.currentTarget; b.disabled = true; b.textContent = "Téléchargement…";
  try {
    const r = await api("/api/ti/maj", {});
    const ok = Object.values(r).filter((s) => s.ok).length;
    toast(`${ok}/${Object.keys(r).length} listes mises à jour`);
    chargerTI(); chargerEtat();
  } catch (e) { toast(e.message); }
  b.disabled = false; b.textContent = "Mettre à jour les listes";
});
$("#form-ioc").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const z = $("#resultat-ioc");
  try {
    const r = await api("/api/ti/verifier", { valeur: $("#ioc").value });
    const c = el("div", "ioc-resultat");
    c.style.setProperty("--g", r.trouve ? "var(--critique)" : "var(--ok)");
    const titre = el("p");
    titre.append(el("b", "", r.trouve ? "⚠ MALVEILLANT" : "✓ NON LISTÉ"), ` · ${r.type}`);
    c.append(titre, el("p", "mono petit", r.valeur),
      el("p", "petit", r.trouve ? `Présent dans : ${r.sources.join(", ")}. Une alerte a été créée.` : "Absent des listes chargées (ça ne garantit pas qu'il est sûr). Vérifie aussi ici :"));
    const liens = el("div", "liens");
    for (const l of r.liens) { const a = el("a", "bouton-fantome bouton-petit", l.nom + " ↗"); a.href = l.url; a.target = "_blank"; a.rel = "noopener"; liens.append(a); }
    c.append(liens);
    z.replaceChildren(c);
  } catch (e) { z.replaceChildren(el("p", "erreur-txt", e.message)); }
});
async function hacherFichier(f) {
  if (!f) return;
  toast("Calcul de l'empreinte…");
  const h = await crypto.subtle.digest("SHA-256", await f.arrayBuffer());
  $("#ioc").value = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
  $("#form-ioc").requestSubmit();
}
const dh = $("#depot-hash");
dh.addEventListener("dragover", (e) => { e.preventDefault(); dh.classList.add("survol"); });
dh.addEventListener("dragleave", () => dh.classList.remove("survol"));
dh.addEventListener("drop", (e) => { e.preventDefault(); dh.classList.remove("survol"); hacherFichier(e.dataTransfer.files[0]); });
$("#fichier-hash").addEventListener("change", (e) => hacherFichier(e.target.files[0]));

// ================= Assistant IA =================
let historiqueChat = [];
function ajouterBulle(role, texte, erreur = false) {
  $(".accueil-chat")?.remove();
  const b = el("div", "bulle " + role + (erreur ? " erreur" : ""));
  if (role === "assistant" && !erreur) b.innerHTML = markdown(texte); else b.textContent = texte;
  $("#fil").append(b);
  $("#fil").scrollTop = $("#fil").scrollHeight;
  return b;
}
async function envoyerQuestion(texte) {
  if (!texte.trim()) return;
  location.hash = "assistant";
  ajouterBulle("user", texte);
  historiqueChat.push({ role: "user", content: texte });
  const attente = el("div", "bulle assistant");
  attente.innerHTML = '<span class="points"><span></span><span></span><span></span></span>';
  $("#fil").append(attente);
  const bouton = $("#form-chat button"); bouton.disabled = true;
  try {
    const { reponse } = await api("/api/chat", { messages: historiqueChat.slice(-20) });
    attente.remove(); ajouterBulle("assistant", reponse);
    historiqueChat.push({ role: "assistant", content: reponse });
  } catch (e) { attente.remove(); historiqueChat.pop(); ajouterBulle("assistant", e.message, true); }
  bouton.disabled = false;
}
$("#form-chat").addEventListener("submit", (ev) => { ev.preventDefault(); const t = $("#question").value; $("#question").value = ""; $("#question").style.height = ""; envoyerQuestion(t); });
$("#question").addEventListener("keydown", (ev) => { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); $("#form-chat").requestSubmit(); } });
$("#question").addEventListener("input", (ev) => { ev.target.style.height = "auto"; ev.target.style.height = ev.target.scrollHeight + "px"; });
$$(".suggestions button").forEach((b) => b.addEventListener("click", () => envoyerQuestion(b.textContent)));
$("#chat-effacer").addEventListener("click", () => { historiqueChat = []; location.reload(); });

// ================= Rapports d'audit =================
function anneau(score) {
  const r = 48, c = 2 * Math.PI * r;
  const div = el("div", "anneau");
  div.innerHTML = `<svg width="112" height="112"><circle cx="56" cy="56" r="${r}" fill="none" stroke="var(--panel2)" stroke-width="8"/>
    <circle cx="56" cy="56" r="${r}" fill="none" stroke="${couleurScore(score)}" stroke-width="8" stroke-linecap="round"
    stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - score / 100)}"/></svg>`;
  div.append(el("b", "", score));
  return div;
}
function verdict(s) {
  return s >= 90 ? "Excellent niveau de sécurité" : s >= 75 ? "Bon niveau, quelques améliorations"
    : s >= 50 ? "Niveau moyen, des corrections sont conseillées" : "Niveau faible, corrige les points critiques en priorité";
}
function afficherRapport(zone, res, { titre, cible, type }) {
  const r = el("div", "rapport carte imprimer");
  const tete = el("div", "rapport-tete"), resume = el("div", "resume"), compteurs = el("div", "compteurs"), actions = el("div", "actions-rapport");
  resume.append(el("h2", "", verdict(res.score)), el("p", "cible-rapport", `${titre} · ${cible}`), compteurs);
  tete.append(anneau(res.score), resume, actions);
  r.append(tete);
  const bPdf = el("button", "bouton-fantome bouton-petit", "⤓ PDF");
  bPdf.onclick = () => { $$(".imprimer").forEach((x) => x !== r && x.classList.remove("imprimer")); r.classList.add("imprimer"); window.print(); };
  const bJson = el("button", "bouton-fantome bouton-petit", "⤓ JSON");
  bJson.onclick = () => telecharger(`audit-${type}-${Date.now()}.json`, JSON.stringify(res, null, 2), "application/json");
  const bIa = el("button", "bouton-fantome bouton-petit", "✦ Expliquer");
  bIa.onclick = () => {
    const liste = res.constats.filter((c) => c.gravite !== "info").map((c) => `- [${NOMS[c.gravite]}] ${c.titre} : ${c.detail}`).join("\n");
    envoyerQuestion(`Voici le résultat d'un audit (${titre}, ${cible}, score ${res.score}/100) :\n${liste || "aucun problème"}\n\nExplique-moi simplement ce que ça veut dire et dans quel ordre corriger.`);
  };
  actions.append(bPdf, bJson, bIa);
  const corps = el("div"); r.append(corps);
  let filtre = null;
  const compte = {};
  res.constats.forEach((c) => (compte[c.gravite] = (compte[c.gravite] || 0) + 1));
  for (const g of ORDRE) {
    if (!compte[g]) continue;
    const b = el("button", "compteur", `${compte[g]} ${NOMS[g]}`);
    b.style.setProperty("--g", `var(--${g})`);
    b.onclick = () => { filtre = filtre === g ? null : g; compteurs.querySelectorAll(".compteur").forEach((x) => x.classList.toggle("actif", x === b && filtre)); dessiner(); };
    compteurs.append(b);
  }
  function dessiner() {
    corps.replaceChildren();
    if (!res.constats.some((c) => c.gravite !== "info")) corps.append(el("p", "tout-va-bien", "✓ Aucun problème détecté."));
    const groupes = {};
    res.constats.filter((c) => !filtre || c.gravite === filtre).forEach((c) => (groupes[c.categorie || "Constats"] ??= []).push(c));
    for (const [cat, liste] of Object.entries(groupes)) {
      const bloc = el("div", "categorie"); bloc.append(el("h3", "", cat));
      for (const c of liste) {
        const d = el("div", "constat"); d.style.setProperty("--g", `var(--${c.gravite})`);
        const h = el("h4"); h.append(el("span", "badge", NOMS[c.gravite]), el("span", "", c.titre));
        d.append(h, el("p", "", c.detail));
        if (c.remede) d.append(el("p", "remede", c.remede));
        if (c.lien) { const a = el("a", "", "Voir le détail ↗"); a.href = c.lien; a.target = "_blank"; a.rel = "noopener"; d.append(a); }
        bloc.append(d);
      }
      corps.append(bloc);
    }
  }
  dessiner();
  if (res.entetes && Object.keys(res.entetes).length) {
    const det = el("details", "entetes");
    det.append(el("summary", "", "Voir les en-têtes de sécurité reçus"), el("pre", "", Object.entries(res.entetes).map(([k, v]) => `${k}: ${v}`).join("\n")));
    r.append(det);
  }
  if (res.avis_ia) { const ia = el("div", "avis-ia reponse-ia"); ia.innerHTML = markdown(res.avis_ia); r.append(el("h3", "", "✦ Relecture par l'IA"), ia); }
  zone.replaceChildren(r);
  r.scrollIntoView({ behavior: "smooth", block: "start" });
}
async function lancerAudit(form, zone, chemin, donnees, infos, message) {
  const bouton = form.querySelector("button[type=submit]");
  bouton.disabled = true; chargement(zone, message);
  try { const res = await api(chemin, donnees); afficherRapport(zone, res, infos(res)); toast("Audit enregistré dans l'historique"); }
  catch (e) { zone.replaceChildren(el("p", "erreur-txt", e.message)); }
  bouton.disabled = false;
}
$("#form-site").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancerAudit(ev.target, $("#rapport-site"), "/api/audit-site", { url: $("#url").value, autorisation: $("#autorisation").checked },
    (r) => ({ titre: "Audit de site", cible: r.url, type: "site" }), "Visite du site, lecture du certificat et des DNS…");
});
$("#form-code").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const ia = $("#code-ia").checked;
  lancerAudit(ev.target, $("#rapport-code"), "/api/audit-code", { code: $("#code").value, ia },
    (r) => ({ titre: "Audit de code", cible: `${r.nb_lignes} lignes`, type: "code" }), ia ? "Analyse et relecture par l'IA…" : "Analyse du code…");
});
$("#form-deps").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancerAudit(ev.target, $("#rapport-deps"), "/api/audit-dependances", { contenu: $("#deps").value },
    (r) => ({ titre: "Audit des dépendances", cible: `${r.nb_dependances} bibliothèques`, type: "dependances" }), "Recherche des failles connues dans OSV.dev…");
});

// ================= Historique des audits =================
async function chargerHistorique() {
  const tb = $("#table-historique");
  const liste = await api("/api/historique").catch(() => []);
  const filtre = $("#filtre-type").value;
  const visibles = liste.filter((a) => !filtre || a.type === filtre);
  if (!visibles.length) { ligneVide(tb, 5, "Aucun audit enregistré."); return; }
  tb.replaceChildren();
  for (const a of visibles) {
    const tr = el("tr");
    const score = el("span", "pastille", a.score ?? "–"); score.style.color = couleurScore(a.score);
    const voir = el("button", "bouton-fantome bouton-petit", "Ouvrir"); voir.onclick = () => ouvrirAudit(a.id);
    const suppr = el("button", "bouton-fantome bouton-petit bouton-danger", "Supprimer"); suppr.style.marginLeft = "6px";
    suppr.onclick = async () => {
      if (suppr.dataset.confirme) { await api(`/api/historique/${a.id}`, null, "DELETE"); toast("Audit supprimé"); chargerHistorique(); }
      else { suppr.dataset.confirme = 1; suppr.textContent = "Confirmer ?"; }
    };
    const act = el("td"); act.append(voir, suppr);
    tr.append(cellule(dateFr(a.date), "date"), cellule(el("span", "type", TYPES[a.type])), cellule(a.cible, "coupe"), cellule(score), act);
    tb.append(tr);
  }
}
$("#filtre-type").addEventListener("change", chargerHistorique);
async function ouvrirAudit(id) {
  const zone = $("#rapport-historique");
  chargement(zone, "Chargement…");
  try { const a = await api(`/api/historique/${id}`); afficherRapport(zone, a.resultat, { titre: `Audit ${TYPES[a.type].toLowerCase()} du ${dateFr(a.date)}`, cible: a.cible, type: a.type }); }
  catch (e) { zone.replaceChildren(el("p", "erreur-txt", e.message)); }
}

// ================= Mot de passe =================
$("#voir-mdp").addEventListener("click", () => {
  const c = $("#mdp"); c.type = c.type === "password" ? "text" : "password";
  $("#voir-mdp").textContent = c.type === "password" ? "Afficher" : "Masquer";
});
$("#mdp").addEventListener("input", (ev) => {
  const m = ev.target.value; let n = 0;
  for (const re of [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/]) if (re.test(m)) n++;
  const s = Math.min(100, m.length * 4 + n * 10);
  $("#jauge-mdp").style.width = s + "%"; $("#jauge-mdp").style.background = couleurScore(s);
});
$("#form-mdp").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const zone = $("#rapport-mdp");
  chargement(zone, "Analyse et vérification des fuites…");
  try {
    const r = await api("/api/mot-de-passe", { mot_de_passe: $("#mdp").value });
    const carte = el("div", "rapport carte"), tete = el("div", "rapport-tete"), resume = el("div", "resume");
    resume.append(el("h2", "", r.niveau), el("p", "cible-rapport", `${r.longueur} caractères · temps pour le casser : ${r.temps}`));
    const fuite = r.fuites === null ? "Vérification des fuites impossible (pas de connexion)."
      : r.fuites ? `⚠ Trouvé dans ${r.fuites.toLocaleString("fr-FR")} fuites de données.` : "✓ Absent des fuites de données connues.";
    const pf = el("p", "", fuite);
    pf.style.color = r.fuites ? "var(--critique)" : r.fuites === 0 ? "var(--ok)" : "var(--mut)";
    resume.append(pf);
    tete.append(anneau(r.score), resume);
    const ul = el("ul"); r.conseils.forEach((c) => ul.append(el("li", "", c)));
    carte.append(tete, el("h3", "", "Conseils"), ul);
    zone.replaceChildren(carte);
  } catch (e) { zone.replaceChildren(el("p", "erreur-txt", e.message)); }
});

// ================= Diagnostic PC =================
async function chargerDiagnostic() {
  const zone = $("#rapport-diag");
  chargement(zone, "Lecture de l'état du PC…");
  try {
    const d = await api("/api/diagnostic");
    const frag = el("div"), grille = el("div", "grille-diag");
    const tuileJauge = (titre, pourcent, texte) => {
      const t = el("div", "tuile"), barre = el("div", "barre"), rempli = el("div");
      rempli.style.width = pourcent + "%"; rempli.style.background = couleurScore(100 - pourcent);
      barre.append(rempli);
      t.append(el("span", "", titre), el("b", "", Math.round(pourcent) + " %"), barre, el("div", "petit", texte));
      return t;
    };
    grille.append(tuileJauge("Processeur", d.processeur.pourcent, `${d.processeur.coeurs} cœurs`));
    grille.append(tuileJauge("Mémoire (RAM)", d.memoire.pourcent, `${d.memoire.utilisee} / ${d.memoire.total} Go`));
    for (const disque of d.disques.slice(0, 4)) grille.append(tuileJauge(`Disque ${disque.nom}`, disque.pourcent, `${disque.libre} Go libres sur ${disque.total} Go`));
    const info = el("div", "tuile");
    const b = el("b", "", d.systeme); b.style.fontSize = "18px";
    info.append(el("span", "", "Système"), b, el("div", "petit", `Démarré le ${d.demarrage}` + (d.batterie ? ` · Batterie ${d.batterie.pourcent} %${d.batterie.secteur ? " (branché)" : ""}` : "")));
    grille.append(info);
    frag.append(grille);
    const g2 = el("div", "grille-2"), alertes = el("div", "carte"), progs = el("div", "carte");
    alertes.append(el("h2", "", "Recommandations"));
    for (const a of d.alertes) {
      const c = el("div", "constat"); c.style.setProperty("--g", `var(--${a.gravite})`);
      const h = el("h4"); h.append(el("span", "badge", NOMS[a.gravite]), el("span", "", a.titre));
      c.append(h); if (a.remede) c.append(el("p", "remede", a.remede));
      alertes.append(c);
    }
    progs.append(el("h2", "", "Programmes les plus gourmands (RAM)"));
    const tb = el("tbody");
    d.programmes.forEach((p) => { const tr = el("tr"); tr.append(cellule(p.nom), cellule(p.ram_mo.toLocaleString("fr-FR") + " Mo", "mono")); tb.append(tr); });
    const table = el("table", "tableau"); table.append(tb); progs.append(table);
    g2.append(alertes, progs); frag.append(g2);
    zone.replaceChildren(frag);
  } catch (e) { zone.replaceChildren(el("p", "erreur-txt", e.message)); }
}
$("#diag-rafraichir").addEventListener("click", chargerDiagnostic);

// Rafraîchit les compteurs du menu régulièrement
setInterval(() => { if (!document.hidden) api("/api/soc/resume").then((r) => {
  $("#badge-alertes").textContent = r.total_ouvertes || ""; $("#badge-incidents").textContent = r.incidents_ouverts || "";
}).catch(() => {}); }, 30000);

afficherPage();
if (location.hash.slice(1) !== "soc" && location.hash) api("/api/soc/resume").then((r) => {
  $("#badge-alertes").textContent = r.total_ouvertes || ""; $("#badge-incidents").textContent = r.incidents_ouverts || "";
}).catch(() => {});
