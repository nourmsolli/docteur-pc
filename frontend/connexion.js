// Page de connexion : création du compte (première fois) ou connexion.
const $ = (s) => document.querySelector(s);
let creation = false;

async function envoyer(chemin, donnees) {
  const r = await fetch(chemin, { method: "POST", headers: { "Content-Type": "application/json", "X-DocteurPC": "1" }, body: JSON.stringify(donnees) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : "Données invalides (le mot de passe doit faire au moins 10 caractères).");
  return j;
}

fetch("/api/auth/etat").then((r) => r.json()).then((e) => {
  if (e.connecte) { location.href = "/"; return; }
  if (!e.compte_cree) {
    creation = true;
    $("#c-surtitre").textContent = "Première utilisation";
    $("#c-titre").textContent = "Crée ton compte";
    $("#c-aide").textContent = "Choisis un identifiant et un mot de passe d'au moins 10 caractères. Tu pourras ensuite activer la double authentification.";
    $("#c-bloc-confirm").hidden = false;
    $("#c-mdp").autocomplete = "new-password";
    $("#c-bouton").textContent = "Créer le compte";
    if (!e.local) { $("#c-aide").textContent = "Le compte doit être créé depuis le PC lui-même (http://127.0.0.1:8000)."; $("#c-form").hidden = true; }
  } else {
    $("#c-aide").textContent = e.deux_facteurs ? "Identifiant, mot de passe, puis le code à 6 chiffres de ton appli d'authentification." : "Identifiant et mot de passe.";
    $("#c-bloc-code").hidden = !e.deux_facteurs;
    $("#c-code").required = e.deux_facteurs;
  }
  $("#c-nom").focus();
});

$("#c-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("#c-erreur").hidden = true;
  try {
    if (creation) {
      if ($("#c-mdp").value !== $("#c-confirm").value) throw new Error("Les deux mots de passe ne sont pas identiques.");
      await envoyer("/api/auth/creer", { nom: $("#c-nom").value, mot_de_passe: $("#c-mdp").value });
      location.href = "/#parametres";
    } else {
      await envoyer("/api/auth/connexion", { nom: $("#c-nom").value, mot_de_passe: $("#c-mdp").value, code: $("#c-code").value });
      location.href = "/";
    }
  } catch (e) {
    $("#c-erreur").textContent = e.message;
    $("#c-erreur").hidden = false;
  }
});
