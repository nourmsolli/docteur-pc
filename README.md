# Docteur PC

Une appli web de **dépannage informatique et de cybersécurité défensive**, écrite en Python.

| Module | Ce qu'il fait |
|---|---|
| **Tableau de bord** | Nombre d'audits, score moyen, courbe d'évolution, derniers audits |
| **Assistant IA** | Tu décris un problème (PC lent, mail suspect…), Claude répond étape par étape |
| **Audit de site** | Visite passive d'un site **qui t'appartient** : HTTPS, certificat, version TLS, en-têtes de sécurité, cookies, contenu mixte, SPF/DMARC (e-mails), security.txt. Score sur 100 |
| **Audit de code** | Repère les failles connues (secret en dur, injection SQL, `eval`, XSS…). Glisser-déposer un fichier. Option : relecture par l'IA |
| **Dépendances** | Colle un `requirements.txt` ou `package.json` : failles connues de chaque version (base OSV.dev) |
| **Mot de passe** | Solidité, temps pour le casser, et présence dans les fuites (sans jamais envoyer le mot de passe) |
| **Diagnostic PC** | Processeur, mémoire, disques, batterie, programmes les plus gourmands + conseils |
| **Historique** | Tous les audits sont enregistrés (fichier `docteurpc.db`), réouvrables, supprimables |

Chaque rapport peut être **exporté en PDF ou JSON**, ou **expliqué par l'IA** en un clic. Thème sombre ou clair.

## Comment ça marche (en 3 phrases)

1. Le **backend** (dossier `backend/`) est un petit serveur Python fait avec FastAPI. C'est lui qui fait les audits et qui parle à Claude.
2. Le **frontend** (dossier `frontend/`) est la page web (HTML, CSS, JavaScript) que tu vois dans ton navigateur.
3. Quand tu cliques sur un bouton, la page envoie une demande au serveur (`/api/...`), le serveur calcule et renvoie le résultat, la page l'affiche.

```
docteur-pc/
├── backend/
│   ├── main.py          ← le serveur : toutes les routes /api/...
│   ├── db.py            ← l'historique (base SQLite)
│   ├── audit_site.py    ← l'audit passif d'un site
│   ├── audit_code.py    ← les règles qui cherchent les failles dans du code
│   ├── audit_deps.py    ← les failles connues des bibliothèques (OSV.dev)
│   ├── mot_de_passe.py  ← le testeur de mot de passe
│   └── diagnostic.py    ← l'état du PC (psutil)
├── frontend/
│   ├── index.html       ← la page
│   ├── style.css        ← le design (thème sombre)
│   └── app.js           ← les boutons et l'envoi au serveur
├── .env.example         ← modèle pour ta clé API
└── requirements.txt     ← la liste des bibliothèques Python
```

## Installation pas à pas

Il te faut : **Python 3.10 ou plus**, **Git** et **VS Code** (avec l'extension « Python » de Microsoft).

### 1. Récupérer le projet

Dans un terminal :

```bash
git clone https://github.com/nourmsolli/docteur-pc.git
cd docteur-pc
code .
```

`code .` ouvre le dossier dans VS Code. (Sinon : VS Code → Fichier → Ouvrir le dossier.)

### 2. Créer un environnement Python et installer les bibliothèques

Dans VS Code, ouvre le terminal (menu **Terminal → Nouveau terminal**) et tape :

**Windows**
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**Mac / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Tu dois voir `(.venv)` au début de la ligne du terminal. Si VS Code demande « utiliser cet environnement ? », réponds **Oui**.

### 3. Mettre ta clé API Claude (pour l'assistant et l'analyse IA)

1. Crée une clé sur https://console.anthropic.com (menu **API Keys**).
2. Copie le fichier `.env.example` et renomme la copie en `.env`.
3. Ouvre `.env` et colle ta clé après `ANTHROPIC_API_KEY=`.

Le fichier `.env` est dans `.gitignore` : **il ne partira jamais sur GitHub**. Ne mets jamais ta clé directement dans le code.

Sans clé, l'audit de code (règles) et l'audit de site marchent quand même ; seul le chat et l'analyse IA sont désactivés.

### 4. Lancer l'appli

```bash
uvicorn backend.main:app --reload
```

Puis ouvre **http://127.0.0.1:8000** dans ton navigateur. 🎉

`--reload` relance le serveur tout seul quand tu modifies un fichier. Pour arrêter : **Ctrl + C** dans le terminal.

Autre façon : dans VS Code, touche **F5** (configuration « Lancer Docteur PC » déjà prête).

## Mettre à jour (quand une nouvelle version sort)

```bash
git pull
pip install -r requirements.txt
```

## Envoyer tes modifications sur GitHub

Après avoir modifié des fichiers :

```bash
git add .
git commit -m "Ce que j'ai changé"
git push
```

Ou dans VS Code : icône **Contrôle de code source** (à gauche) → écris un message → **Valider** → **Synchroniser**.

## Pour aller plus loin

- Ajouter une règle d'audit : ajoute une ligne dans la liste `REGLES` de `backend/audit_code.py`.
- Voir toutes les routes de l'API et les tester : http://127.0.0.1:8000/docs (page générée par FastAPI).
- Tester l'audit de site sans la page web : `python -m backend.audit_site mon-site.fr`

## Règles d'usage

L'audit de site est **passif** (une simple visite), mais n'audite que des sites qui t'appartiennent ou pour lesquels tu as une autorisation écrite. Les adresses de réseau local sont refusées.
