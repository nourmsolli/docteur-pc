"""Audit de code par règles simples (sans IA).

Chaque règle est une expression régulière qui repère un motif dangereux connu.
C'est rapide et gratuit, mais ça ne remplace pas une vraie relecture :
le bouton « Analyse IA » de l'appli complète avec Claude.
"""
import re

# (gravité, titre, motif regex, explication, remède)
REGLES = [
    ("critique", "Exécution de code dynamique (eval/exec)", r"\b(eval|exec)\s*\(",
     "Si une donnée de l'utilisateur arrive ici, il peut exécuter n'importe quoi.",
     "Éviter eval/exec. En Python, ast.literal_eval pour lire des valeurs simples."),
    ("critique", "Commande système avec shell", r"os\.system\s*\(|shell\s*=\s*True",
     "Risque d'injection de commande si la commande contient une saisie utilisateur.",
     "Utiliser subprocess.run([...]) avec une liste d'arguments, sans shell=True."),
    ("eleve", "Requête SQL construite à la main", r"(execute|query)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(\+|%))",
     "Injection SQL possible si une variable vient de l'utilisateur.",
     "Utiliser des requêtes paramétrées : execute(\"... WHERE id = ?\", (id,))."),
    ("eleve", "Secret écrit en dur", r"(?i)(password|passwd|secret|api_?key|token)\s*[:=]\s*[\"'][^\"']{6,}[\"']",
     "Un mot de passe ou une clé dans le code finit souvent sur GitHub.",
     "Le mettre dans un fichier .env (ignoré par git) et le lire avec os.getenv."),
    ("eleve", "Désérialisation dangereuse", r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)",
     "Lire des données non fiables avec pickle/yaml.load peut exécuter du code.",
     "Utiliser json, ou yaml.safe_load."),
    ("moyen", "Vérification HTTPS désactivée", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false",
     "La connexion peut être interceptée (attaque de l'homme du milieu).",
     "Laisser la vérification du certificat activée."),
    ("moyen", "Insertion HTML non filtrée (XSS)", r"\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML",
     "Du texte venant de l'utilisateur peut injecter du JavaScript.",
     "Utiliser textContent, ou échapper le texte avant de l'insérer."),
    ("moyen", "Mode debug activé", r"(?i)debug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True",
     "Le mode debug affiche des détails internes, parfois une console à distance.",
     "Désactiver le debug en production."),
    ("faible", "Hachage faible (MD5/SHA1)", r"(?i)\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)",
     "MD5 et SHA1 sont cassés pour la sécurité (mots de passe notamment).",
     "Pour les mots de passe : bcrypt ou argon2. Sinon : sha256."),
    ("faible", "Aléatoire non sécurisé", r"\brandom\.(random|randint|choice)\s*\(|Math\.random\s*\(",
     "Ce hasard est prévisible : pas pour des jetons ou mots de passe.",
     "Utiliser le module secrets (Python) ou crypto.getRandomValues (JS)."),
]

POINTS = {"critique": 25, "eleve": 15, "moyen": 8, "faible": 4, "info": 1}


def auditer_code(code):
    constats = []
    lignes = code.splitlines()
    for gravite, titre, motif, detail, remede in REGLES:
        regex = re.compile(motif)
        trouvees = [i + 1 for i, l in enumerate(lignes) if regex.search(l)]
        if trouvees:
            constats.append({
                "gravite": gravite,
                "titre": titre,
                "detail": f"{detail} (ligne{'s' if len(trouvees) > 1 else ''} {', '.join(map(str, trouvees[:10]))})",
                "remede": remede,
            })
    score = max(0, 100 - sum(POINTS[c["gravite"]] for c in constats))
    return {"score": score, "constats": constats, "nb_lignes": len(lignes)}
