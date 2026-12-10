// Docteur PC : toute la logique de la page.
// La page parle au backend Python avec fetch("/api/...").

const $ = (sel) => document.querySelector(sel);
const NOMS = { critique: "Critique", eleve: "Élevé", moyen: "Moyen", faible: "Faible", info: "Info" };
const ORDRE = Object.keys(NOMS);
const TYPES = { site: "Site", code: "Code", dependances: "Dépendances" };

// ================= Outils =================

// Crée un élément. textContent = le texte n'est jamais interprété comme du HTML (pas de XSS).
function el(tag, classe, texte) {
  const e = document.createElement(tag);
  if (classe) e.className = classe;
  if (texte !== undefined && texte !== null) e.textContent = texte;
  return e;
}

async function api(chemin, donnees, methode) {
  const rep = await fetch(chemin, {
    method: methode || (donnees ? "POST" : "GET"),
    headers: { "Content-Type": "application/json" },
    body: donnees ? JSON.stringify(donnees) : undefined,
  });
  const json = await rep.json().catch(() => ({}));
  if (!rep.ok) throw new Error(typeof json.detail === "string" ? json.detail : "Données invalides.");
  return json;
}

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("visible");
  clearTimeout(toast.minuteur);
  toast.minuteur = setTimeout(() => t.classList.remove("visible"), 2500);
}

function couleurScore(s) {
  if (s === null || s === undefined) return "var(--info)";
  return s >= 80 ? "var(--ok)" : s >= 50 ? "var(--moyen)" : "var(--critique)";
}

function dateFr(iso) {
  return new Date(iso).toLocaleString("fr-FR", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

function chargement(zone, texte) {
  const c = el("div", "chargement");
  c.append(el("div", "rond"), el("span", "", texte));
  zone.replaceChildren(c);
}

// Mini Markdown sûr : on échappe d'abord tout le HTML, puis on ajoute gras, listes, code...
function markdown(texte) {
  const echappe = texte.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const blocs = echappe.split(/```/);
  let html = "";
  blocs.forEach((bloc, i) => {
    if (i % 2) { html += "<pre><code>" + bloc.replace(/^\w*\n/, "") + "</code></pre>"; return; }
    let liste = null;
    for (const ligne of bloc.split("\n")) {
      const puce = ligne.match(/^\s*[-*•]\s+(.*)/), num = ligne.match(/^\s*\d+[.)]\s+(.*)/);
      const type = puce ? "ul" : num ? "ol" : null;
      if (liste && type !== liste) { html += `</${liste}>`; liste = null; }
      if (type) {
        if (!liste) { html += `<${type}>`; liste = type; }
        html += "<li>" + enLigne((puce || num)[1]) + "</li>";
      } else if (/^#{1,4}\s/.test(ligne)) {
        html += "<h4>" + enLigne(ligne.replace(/^#+\s/, "")) + "</h4>";
      } else if (ligne.trim()) {
        html += "<p>" + enLigne(ligne) + "</p>";
      }
    }
    if (liste) html += `</${liste}>`;
  });
  return html;
}
function enLigne(t) {
  return t.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>");
}

function telecharger(nom, contenu, type) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([contenu], { type }));
  a.download = nom;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ================= Navigation =================
const pages = { accueil: chargerAccueil, historique: chargerHistorique, diagnostic: chargerDiagnostic };

function afficherPage() {
  const nom = location.hash.slice(1) || "accueil";
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + nom));
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("actif", a.dataset.page === nom));
  if (pages[nom]) pages[nom]();
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", afficherPage);

// Thème clair / sombre (mémorisé dans le navigateur)
const themeSauve = localStorage.getItem("theme");
if (themeSauve) document.documentElement.dataset.theme = themeSauve;
$("#theme").addEventListener("click", () => {
  const t = document.documentElement.dataset.theme === "clair" ? "sombre" : "clair";
  document.documentElement.dataset.theme = t;
  localStorage.setItem("theme", t);
});

// État du serveur et de la clé API
let cleApi = false;
api("/api/etat")
  .then((e) => {
    cleApi = e.cle_api;
    $("#etat").textContent = e.cle_api ? `Prêt · v${e.version}` : "Prêt · IA désactivée (pas de clé)";
    $("#etat").className = "etat " + (e.cle_api ? "ok" : "moyen");
  })
  .catch(() => { $("#etat").textContent = "Serveur injoignable"; $("#etat").className = "etat ko"; });

// ================= Tableau de bord =================
async function chargerAccueil() {
  const [stats, liste] = await Promise.all([api("/api/stats"), api("/api/historique")]).catch(() => [null, []]);
  if (!stats) return;
  $("#kpi-total").textContent = stats.total;
  $("#kpi-score").textContent = stats.score_moyen ?? "–";
  $("#kpi-score").style.color = couleurScore(stats.score_moyen);
  $("#kpi-site").textContent = stats.par_type.site || 0;
  $("#kpi-code").textContent = (stats.par_type.code || 0) + (stats.par_type.dependances || 0);
  dessinerCourbe($("#courbe"), stats.evolution);

  const ul = $("#derniers");
  ul.replaceChildren();
  if (!liste.length) ul.append(el("li", "vide", "Aucun audit pour l'instant. Lance ton premier audit !"));
  for (const a of liste.slice(0, 6)) ul.append(ligneAudit(a));
}

function ligneAudit(a) {
  const li = el("li");
  const p = el("span", "pastille", a.score ?? "–");
  p.style.color = couleurScore(a.score);
  const texte = el("div", "cible");
  texte.append(el("div", "", a.cible), el("small", "", `${TYPES[a.type]} · ${dateFr(a.date)}`));
  li.append(p, texte);
  li.addEventListener("click", () => { location.hash = "historique"; ouvrirAudit(a.id); });
  return li;
}

// Petite courbe SVG des 20 derniers scores
function dessinerCourbe(zone, points) {
  zone.replaceChildren();
  if (points.length < 2) { zone.append(el("div", "vide", "La courbe apparaîtra après deux audits.")); return; }
  const L = 600, H = 190, m = 24;
  const x = (i) => m + (i * (L - 2 * m)) / (points.length - 1);
  const y = (s) => H - m - (s / 100) * (H - 2 * m);
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${L} ${H}`);
  for (const g of [0, 50, 100]) {
    const l = document.createElementNS(NS, "line");
    Object.entries({ x1: m, x2: L - m, y1: y(g), y2: y(g), stroke: "var(--line)", "stroke-dasharray": "3 4" })
      .forEach(([k, v]) => l.setAttribute(k, v));
    const t = document.createElementNS(NS, "text");
    Object.entries({ x: 0, y: y(g) + 4, fill: "var(--mut)", "font-size": 11 }).forEach(([k, v]) => t.setAttribute(k, v));
    t.textContent = g;
    svg.append(l, t);
  }
  const chemin = document.createElementNS(NS, "polyline");
  chemin.setAttribute("points", points.map((p, i) => `${x(i)},${y(p.score)}`).join(" "));
  Object.entries({ fill: "none", stroke: "var(--rose)", "stroke-width": 2.5, "stroke-linejoin": "round" })
    .forEach(([k, v]) => chemin.setAttribute(k, v));
  svg.append(chemin);
  points.forEach((p, i) => {
    const c = document.createElementNS(NS, "circle");
    Object.entries({ cx: x(i), cy: y(p.score), r: 4, fill: couleurScore(p.score) }).forEach(([k, v]) => c.setAttribute(k, v));
    const titre = document.createElementNS(NS, "title");
    titre.textContent = `${TYPES[p.type]} · ${p.score}/100 · ${dateFr(p.date)}`;
    c.append(titre);
    svg.append(c);
  });
  zone.append(svg);
}

// ================= Assistant =================
let historiqueChat = [];

function ajouterBulle(role, texte, erreur = false) {
  $(".accueil-chat")?.remove();
  const b = el("div", "bulle " + role + (erreur ? " erreur" : ""));
  if (role === "assistant" && !erreur) b.innerHTML = markdown(texte); // markdown() échappe le HTML
  else b.textContent = texte;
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
  $("#fil").scrollTop = $("#fil").scrollHeight;
  const bouton = $("#form-chat button");
  bouton.disabled = true;
  try {
    const { reponse } = await api("/api/chat", { messages: historiqueChat.slice(-20) });
    attente.remove();
    ajouterBulle("assistant", reponse);
    historiqueChat.push({ role: "assistant", content: reponse });
  } catch (e) {
    attente.remove();
    historiqueChat.pop();
    ajouterBulle("assistant", e.message, true);
  } finally {
    bouton.disabled = false;
  }
}

$("#form-chat").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const t = $("#question").value;
  $("#question").value = "";
  $("#question").style.height = "";
  envoyerQuestion(t);
});
$("#question").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); $("#form-chat").requestSubmit(); }
});
$("#question").addEventListener("input", (ev) => {
  ev.target.style.height = "auto";
  ev.target.style.height = ev.target.scrollHeight + "px";
});
document.querySelectorAll(".suggestions button").forEach((b) =>
  b.addEventListener("click", () => envoyerQuestion(b.textContent)));
$("#chat-effacer").addEventListener("click", () => { historiqueChat = []; location.reload(); });

// ================= Rapport d'audit (commun à tous les audits) =================
function anneau(score) {
  const r = 52, c = 2 * Math.PI * r;
  const div = el("div", "anneau");
  div.innerHTML = `<svg width="120" height="120"><circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--panel2)" stroke-width="10"/>
    <circle cx="60" cy="60" r="${r}" fill="none" stroke="${couleurScore(score)}" stroke-width="10" stroke-linecap="round"
    stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - score / 100)}"/></svg>`;
  const b = el("b", "", score);
  div.append(b);
  return div;
}

function verdict(score) {
  if (score >= 90) return "Excellent niveau de sécurité";
  if (score >= 75) return "Bon niveau, quelques améliorations";
  if (score >= 50) return "Niveau moyen, des corrections sont conseillées";
  return "Niveau faible, corrige les points critiques en priorité";
}

function afficherRapport(zone, res, { titre, cible, type }) {
  const r = el("div", "rapport carte imprimer");
  // En-tête : score + résumé
  const tete = el("div", "rapport-tete");
  const resume = el("div", "resume");
  resume.append(el("h2", "", verdict(res.score)), el("p", "cible-rapport", `${titre} · ${cible}`));
  const compteurs = el("div", "compteurs");
  resume.append(compteurs);
  const actions = el("div", "actions-rapport");
  tete.append(anneau(res.score), resume, actions);
  r.append(tete);

  // Boutons d'action
  const bPdf = el("button", "bouton-fantome bouton-petit", "⤓ PDF");
  bPdf.onclick = () => {
    document.querySelectorAll(".imprimer").forEach((x) => x !== r && x.classList.remove("imprimer"));
    r.classList.add("imprimer");
    window.print();
  };
  const bJson = el("button", "bouton-fantome bouton-petit", "⤓ JSON");
  bJson.onclick = () => telecharger(`audit-${type}-${Date.now()}.json`, JSON.stringify(res, null, 2), "application/json");
  const bIa = el("button", "bouton-fantome bouton-petit", "✦ Expliquer avec l'IA");
  bIa.onclick = () => {
    const liste = res.constats.filter((c) => c.gravite !== "info")
      .map((c) => `- [${NOMS[c.gravite]}] ${c.titre} : ${c.detail}`).join("\n");
    envoyerQuestion(`Voici le résultat d'un audit (${titre}, ${cible}, score ${res.score}/100) :\n${liste || "aucun problème"}\n\nExplique-moi simplement ce que ça veut dire et dans quel ordre corriger.`);
  };
  actions.append(bPdf, bJson, bIa);

  // Constats groupés par catégorie, avec filtre par gravité
  const corps = el("div");
  r.append(corps);
  let filtre = null;
  const compte = {};
  res.constats.forEach((c) => (compte[c.gravite] = (compte[c.gravite] || 0) + 1));
  for (const g of ORDRE) {
    if (!compte[g]) continue;
    const b = el("button", "compteur", `${compte[g]} ${NOMS[g]}`);
    b.style.setProperty("--g", `var(--${g})`);
    b.onclick = () => {
      filtre = filtre === g ? null : g;
      compteurs.querySelectorAll(".compteur").forEach((x) => x.classList.toggle("actif", x === b && filtre));
      dessiner();
    };
    compteurs.append(b);
  }

  function dessiner() {
    corps.replaceChildren();
    const visibles = res.constats.filter((c) => !filtre || c.gravite === filtre);
    if (!res.constats.some((c) => c.gravite !== "info")) corps.append(el("p", "tout-va-bien", "✓ Aucun problème détecté."));
    const groupes = {};
    visibles.forEach((c) => (groupes[c.categorie || "Constats"] ??= []).push(c));
    for (const [cat, liste] of Object.entries(groupes)) {
      const bloc = el("div", "categorie");
      bloc.append(el("h3", "", cat));
      for (const c of liste) {
        const d = el("div", "constat");
        d.style.setProperty("--g", `var(--${c.gravite})`);
        const h = el("h4");
        h.append(el("span", "badge", NOMS[c.gravite]), el("span", "", c.titre));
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
    det.append(el("summary", "", "Voir les en-têtes de sécurité reçus"),
      el("pre", "", Object.entries(res.entetes).map(([k, v]) => `${k}: ${v}`).join("\n")));
    r.append(det);
  }
  if (res.avis_ia) {
    const ia = el("div", "avis-ia carte");
    const texte = el("div", "texte");
    texte.innerHTML = markdown(res.avis_ia);
    ia.append(el("h2", "", "✦ Relecture par l'IA"), texte);
    r.append(ia);
  }
  zone.replaceChildren(r);
  r.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function lancerAudit(form, zone, chemin, donnees, infos, message) {
  const bouton = form.querySelector("button[type=submit]");
  bouton.disabled = true;
  chargement(zone, message);
  try {
    const res = await api(chemin, donnees);
    afficherRapport(zone, res, infos(res));
    toast("Audit enregistré dans l'historique");
  } catch (e) {
    zone.replaceChildren(el("p", "erreur-txt", e.message));
  } finally {
    bouton.disabled = false;
  }
}

// ================= Audits =================
$("#form-site").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancerAudit(ev.target, $("#rapport-site"), "/api/audit-site",
    { url: $("#url").value, autorisation: $("#autorisation").checked },
    (r) => ({ titre: "Audit de site", cible: r.url, type: "site" }),
    "Visite du site, lecture du certificat et des DNS…");
});

$("#form-code").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const ia = $("#code-ia").checked;
  if (ia && !cleApi) { toast("Ajoute ta clé API dans .env pour utiliser l'IA"); return; }
  lancerAudit(ev.target, $("#rapport-code"), "/api/audit-code", { code: $("#code").value, ia },
    (r) => ({ titre: "Audit de code", cible: `${r.nb_lignes} lignes`, type: "code" }),
    ia ? "Analyse des règles et relecture par l'IA (quelques secondes)…" : "Analyse du code…");
});

$("#form-deps").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancerAudit(ev.target, $("#rapport-deps"), "/api/audit-dependances", { contenu: $("#deps").value },
    (r) => ({ titre: "Audit des dépendances", cible: `${r.nb_dependances} bibliothèques`, type: "dependances" }),
    "Recherche des failles connues dans OSV.dev…");
});

// Glisser-déposer ou choisir un fichier pour remplir une zone de texte
document.querySelectorAll(".zone-depot").forEach((z) => {
  const cible = $("#" + z.dataset.cible);
  const lire = (f) => f && f.text().then((t) => { cible.value = t; toast(`Fichier « ${f.name} » chargé`); });
  z.addEventListener("dragover", (e) => { e.preventDefault(); z.classList.add("survol"); });
  z.addEventListener("dragleave", () => z.classList.remove("survol"));
  z.addEventListener("drop", (e) => { e.preventDefault(); z.classList.remove("survol"); lire(e.dataTransfer.files[0]); });
  z.querySelector("input[type=file]").addEventListener("change", (e) => lire(e.target.files[0]));
});

// ================= Mot de passe =================
$("#voir-mdp").addEventListener("click", () => {
  const champ = $("#mdp");
  champ.type = champ.type === "password" ? "text" : "password";
  $("#voir-mdp").textContent = champ.type === "password" ? "Afficher" : "Masquer";
});

// Jauge instantanée (calcul local, rien n'est envoyé)
$("#mdp").addEventListener("input", (ev) => {
  const m = ev.target.value;
  let n = 0;
  for (const re of [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/]) if (re.test(m)) n++;
  const score = Math.min(100, m.length * 4 + n * 10);
  const j = $("#jauge-mdp");
  j.style.width = score + "%";
  j.style.background = couleurScore(score);
});

$("#form-mdp").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const zone = $("#rapport-mdp");
  chargement(zone, "Analyse et vérification des fuites…");
  try {
    const r = await api("/api/mot-de-passe", { mot_de_passe: $("#mdp").value });
    const carte = el("div", "rapport carte");
    const tete = el("div", "rapport-tete");
    const resume = el("div", "resume");
    resume.append(el("h2", "", r.niveau), el("p", "cible-rapport", `${r.longueur} caractères · temps pour le casser : ${r.temps}`));
    const fuite = r.fuites === null ? "Vérification des fuites impossible (pas de connexion)."
      : r.fuites ? `⚠ Trouvé dans ${r.fuites.toLocaleString("fr-FR")} fuites de données.` : "✓ Absent des fuites de données connues.";
    const pf = el("p", "", fuite);
    pf.style.color = r.fuites ? "var(--critique)" : r.fuites === 0 ? "var(--ok)" : "var(--mut)";
    resume.append(pf);
    tete.append(anneau(r.score), resume);
    const ul = el("ul");
    r.conseils.forEach((c) => ul.append(el("li", "", c)));
    carte.append(tete, el("h3", "", "Conseils"), ul);
    zone.replaceChildren(carte);
  } catch (e) {
    zone.replaceChildren(el("p", "erreur-txt", e.message));
  }
});

// ================= Diagnostic PC =================
async function chargerDiagnostic() {
  const zone = $("#rapport-diag");
  chargement(zone, "Lecture de l'état du PC…");
  try {
    const d = await api("/api/diagnostic");
    const frag = el("div");
    const grille = el("div", "grille-diag");
    const tuileJauge = (titre, pourcent, texte) => {
      const t = el("div", "tuile");
      const barre = el("div", "barre"), rempli = el("div");
      rempli.style.width = pourcent + "%";
      rempli.style.background = couleurScore(100 - pourcent);
      barre.append(rempli);
      const b = el("b", "", Math.round(pourcent) + " %");
      t.append(el("span", "", titre), b, barre, el("div", "petit", texte));
      return t;
    };
    grille.append(tuileJauge("Processeur", d.processeur.pourcent, `${d.processeur.coeurs} cœurs`));
    grille.append(tuileJauge("Mémoire (RAM)", d.memoire.pourcent, `${d.memoire.utilisee} / ${d.memoire.total} Go`));
    for (const disque of d.disques.slice(0, 4))
      grille.append(tuileJauge(`Disque ${disque.nom}`, disque.pourcent, `${disque.libre} Go libres sur ${disque.total} Go`));
    const info = el("div", "tuile");
    info.append(el("span", "", "Système"), el("b", "", d.systeme), el("div", "petit", `Démarré le ${d.demarrage}` +
      (d.batterie ? ` · Batterie ${d.batterie.pourcent} %${d.batterie.secteur ? " (branché)" : ""}` : "")));
    info.querySelector("b").style.fontSize = "20px";
    grille.append(info);
    frag.append(grille);

    const g2 = el("div", "grille-2");
    const alertes = el("div", "carte");
    alertes.append(el("h2", "", "Recommandations"));
    for (const a of d.alertes) {
      const c = el("div", "constat");
      c.style.setProperty("--g", `var(--${a.gravite})`);
      const h = el("h4");
      h.append(el("span", "badge", NOMS[a.gravite]), el("span", "", a.titre));
      c.append(h);
      if (a.remede) c.append(el("p", "remede", a.remede));
      alertes.append(c);
    }
    const progs = el("div", "carte");
    progs.append(el("h2", "", "Programmes les plus gourmands (RAM)"));
    const table = el("table", "tableau");
    const tb = el("tbody");
    d.programmes.forEach((p) => {
      const tr = el("tr");
      tr.append(el("td", "", p.nom), el("td", "", p.ram_mo.toLocaleString("fr-FR") + " Mo"));
      tb.append(tr);
    });
    table.append(tb);
    progs.append(table);
    g2.append(alertes, progs);
    frag.append(g2);
    zone.replaceChildren(frag);
  } catch (e) {
    zone.replaceChildren(el("p", "erreur-txt", e.message));
  }
}
$("#diag-rafraichir").addEventListener("click", chargerDiagnostic);

// ================= Historique =================
async function chargerHistorique() {
  const tb = $("#table-historique");
  const liste = await api("/api/historique").catch(() => []);
  const filtre = $("#filtre-type").value;
  tb.replaceChildren();
  const visibles = liste.filter((a) => !filtre || a.type === filtre);
  if (!visibles.length) {
    const tr = el("tr"), td = el("td", "petit", "Aucun audit enregistré.");
    td.colSpan = 5; tr.append(td); tb.append(tr);
  }
  for (const a of visibles) {
    const tr = el("tr");
    const score = el("span", "pastille", a.score ?? "–");
    score.style.color = couleurScore(a.score);
    const tdScore = el("td"); tdScore.append(score);
    const tdType = el("td"); tdType.append(el("span", "type", TYPES[a.type]));
    const tdActions = el("td");
    const voir = el("button", "bouton-fantome bouton-petit", "Ouvrir");
    voir.onclick = () => ouvrirAudit(a.id);
    const suppr = el("button", "bouton-fantome bouton-petit", "Supprimer");
    suppr.style.marginLeft = "6px";
    suppr.onclick = async () => {
      if (suppr.dataset.confirme) { await api(`/api/historique/${a.id}`, null, "DELETE"); toast("Audit supprimé"); chargerHistorique(); }
      else { suppr.dataset.confirme = 1; suppr.textContent = "Confirmer ?"; }
    };
    tdActions.append(voir, suppr);
    tr.append(el("td", "", dateFr(a.date)), tdType, el("td", "cible", a.cible), tdScore, tdActions);
    tb.append(tr);
  }
}
$("#filtre-type").addEventListener("change", chargerHistorique);

async function ouvrirAudit(id) {
  const zone = $("#rapport-historique");
  chargement(zone, "Chargement…");
  try {
    const a = await api(`/api/historique/${id}`);
    afficherRapport(zone, a.resultat, { titre: `Audit ${TYPES[a.type].toLowerCase()} du ${dateFr(a.date)}`, cible: a.cible, type: a.type });
  } catch (e) {
    zone.replaceChildren(el("p", "erreur-txt", e.message));
  }
}

afficherPage();
