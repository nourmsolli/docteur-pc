// Docteur PC : le frontend parle au backend via fetch("/api/...")

const $ = (sel) => document.querySelector(sel);
const NOMS = { critique: "Critique", eleve: "Élevé", moyen: "Moyen", faible: "Faible", info: "Info" };

// Petit outil : créer un élément avec du texte (textContent = pas de faille XSS)
function el(tag, classe, texte) {
  const e = document.createElement(tag);
  if (classe) e.className = classe;
  if (texte !== undefined) e.textContent = texte;
  return e;
}

// Envoie du JSON au backend et renvoie la réponse (ou lève une erreur lisible)
async function api(chemin, donnees) {
  const rep = await fetch(chemin, {
    method: donnees ? "POST" : "GET",
    headers: { "Content-Type": "application/json" },
    body: donnees ? JSON.stringify(donnees) : undefined,
  });
  const json = await rep.json().catch(() => ({}));
  if (!rep.ok) {
    const msg = typeof json.detail === "string" ? json.detail : "Données invalides.";
    throw new Error(msg);
  }
  return json;
}

// ---------- Onglets ----------
document.querySelectorAll(".onglet").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".onglet").forEach((x) => x.classList.toggle("actif", x === b));
    document.querySelectorAll(".vue").forEach((v) => v.classList.toggle("active", v.id === "vue-" + b.dataset.vue));
  })
);

// ---------- État du serveur ----------
api("/api/etat")
  .then((e) => {
    $("#etat").textContent = e.cle_api ? "Serveur prêt" : "Clé API absente (chat désactivé)";
    $("#etat").className = "etat " + (e.cle_api ? "ok" : "ko");
  })
  .catch(() => { $("#etat").textContent = "Serveur injoignable"; $("#etat").className = "etat ko"; });

// ---------- Chat ----------
const historique = [];

function ajouterBulle(role, texte, erreur = false) {
  const b = el("div", "bulle " + role + (erreur ? " erreur" : ""), texte);
  $("#fil").append(b);
  b.scrollIntoView({ behavior: "smooth", block: "end" });
  return b;
}

$("#form-chat").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const texte = $("#question").value.trim();
  if (!texte) return;
  $("#question").value = "";
  ajouterBulle("user", texte);
  historique.push({ role: "user", content: texte });
  const attente = ajouterBulle("assistant", "…");
  const bouton = ev.submitter; bouton.disabled = true;
  try {
    const { reponse } = await api("/api/chat", { messages: historique.slice(-20) });
    attente.textContent = reponse;
    historique.push({ role: "assistant", content: reponse });
  } catch (e) {
    attente.remove();
    historique.pop();
    ajouterBulle("assistant", e.message, true);
  } finally {
    bouton.disabled = false;
  }
});

// Entrée = envoyer, Maj+Entrée = nouvelle ligne
$("#question").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); $("#form-chat").requestSubmit(); }
});

// ---------- Affichage d'un rapport ----------
function afficherRapport(zone, res, titre) {
  zone.replaceChildren();
  const r = el("div", "rapport");
  const s = el("div", "score");
  s.append(el("b", "", res.score), el("span", "", "/ 100 · " + titre));
  r.append(s);
  const problemes = res.constats.filter((c) => c.gravite !== "info");
  if (problemes.length === 0) r.append(el("p", "vide", "Aucun problème détecté par les règles automatiques."));
  for (const c of res.constats) {
    const d = el("div", "constat");
    d.style.setProperty("--g", `var(--${c.gravite})`);
    const h = el("h3");
    h.append(el("span", "badge", NOMS[c.gravite]), c.titre);
    d.append(h, el("p", "", c.detail));
    if (c.remede) d.append(el("p", "remede", c.remede));
    r.append(d);
  }
  if (res.avis_ia) {
    r.append(el("h3", "", "Analyse IA"), el("div", "avis-ia", res.avis_ia));
  }
  zone.append(r);
}

async function lancer(form, zone, chemin, donnees, titre) {
  const bouton = form.querySelector("button");
  bouton.disabled = true;
  const ancien = bouton.textContent;
  bouton.textContent = "Analyse en cours…";
  zone.replaceChildren();
  try {
    const res = await api(chemin, donnees);
    afficherRapport(zone, res, titre(res));
  } catch (e) {
    zone.replaceChildren(el("p", "erreur-txt", e.message));
  } finally {
    bouton.disabled = false;
    bouton.textContent = ancien;
  }
}

// ---------- Audit de code ----------
$("#form-code").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancer(ev.target, $("#rapport-code"), "/api/audit-code",
    { code: $("#code").value, ia: $("#code-ia").checked },
    (r) => `${r.nb_lignes} lignes analysées`);
});

// ---------- Audit de site ----------
$("#form-site").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lancer(ev.target, $("#rapport-site"), "/api/audit-site",
    { url: $("#url").value, autorisation: $("#autorisation").checked },
    (r) => r.url);
});
