# Docteur PC · SOC

Une **plateforme SOC** (Security Operations Center, « centre de sécurité ») **gratuite**, plus des outils de dépannage, écrite en Python. Elle surveille ton PC Windows, détecte les événements suspects, gère les alertes et les incidents, et explique tout avec une IA locale gratuite.

## Le centre de sécurité (SOC)

| Module | Ce qu'il fait |
|---|---|
| **Vue d'ensemble** | Niveau de menace, alertes ouvertes, graphique sur 14 jours, tactiques MITRE ATT&CK, état des capteurs. Analyse automatique toutes les 30 min |
| **Alertes** | Triage : filtrer, marquer en cours / résolue / faux positif, regrouper en incident, explication par l'IA |
| **Incidents** | Suivi d'un incident (ouvert → analyse → confiné → clos), chronologie, notes, plan de réponse rédigé par l'IA |
| **Journaux** | Événements de sécurité Windows (connexions ratées, comptes créés, ajout admin, journal effacé, service installé, antivirus, PowerShell suspect) + analyse de fichiers de logs web/SSH (injection SQL, XSS, scanners, force brute) |
| **Surveillance du poste** | Antivirus et pare-feu, processus suspects (faux fichiers système, dossiers temporaires, outils d'attaque), connexions réseau, programmes au démarrage |
| **Renseignement** | Listes gratuites de menaces (abuse.ch Feodo/URLhaus/MalwareBazaar, Emerging Threats) + vérification d'une IP, d'un domaine, d'une URL ou d'un fichier (empreinte SHA-256) |

| **Réseau local** | Liste les appareils connectés à ton Wi-Fi, tu approuves ceux que tu connais ; un appareil inconnu déclenche une alerte |
| **Réponse** | Bloquer une IP dans le pare-feu Windows ou arrêter un processus en un clic (avec confirmation), journal des actions. Option `AUTO_BLOQUER=1` pour bloquer seul les IP malveillantes |
| **Rapports PDF** | Rapport de sécurité généré chaque semaine automatiquement (dossier `rapports/`), ou à la demande |
| **Connexion** | Mot de passe + double authentification (Google/Microsoft Authenticator), blocage 15 min après 5 erreurs |

Chaque règle de détection est reliée à une technique **MITRE ATT&CK** (la référence mondiale des techniques d'attaque).

> 💡 Pour lire le journal « Sécurité » de Windows (connexions ratées, comptes…), lance VS Code **en administrateur** (clic droit → Exécuter en tant qu'administrateur) avant de démarrer le serveur.

## Les audits et outils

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
│   ├── ia.py            ← l'IA (Ollama gratuit, ou Claude)
│   ├── auth.py          ← connexion + double authentification
│   ├── rapport_pdf.py   ← rapport PDF hebdomadaire
│   ├── soc/             ← le centre de sécurité
│   │   ├── regles.py        ← les règles de détection + MITRE ATT&CK
│   │   ├── journaux.py      ← journaux Windows et fichiers de logs
│   │   ├── endpoint.py      ← processus, réseau, démarrage, antivirus
│   │   ├── renseignement.py ← listes de menaces gratuites
│   │   ├── reseau_local.py  ← scan des appareils du Wi-Fi
│   │   ├── reponse.py       ← bloquer une IP, arrêter un processus
│   │   └── moteur.py        ← lance toutes les analyses
│   ├── db.py            ← la base SQLite (audits, alertes, incidents)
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

### 3. Installer l'IA gratuite (Ollama)

1. Télécharge et installe Ollama : https://ollama.com/download (gratuit). Une icône de lama apparaît près de l'heure.
2. Dans un terminal, télécharge le modèle (environ 2 Go) :
   ```bash
   ollama pull qwen2.5:3b
   ```
3. Copie `.env.example` en `.env` (les réglages par défaut utilisent déjà Ollama).

L'IA tourne **sur ton PC** : gratuit et rien n'est envoyé sur internet. Tout le reste de l'appli marche aussi sans IA.

(Option payante : mets `IA_FOURNISSEUR=claude` et ta clé `ANTHROPIC_API_KEY` dans `.env`. Le fichier `.env` n'est jamais envoyé sur GitHub.)

### 4. Lancer l'appli

```bash
uvicorn backend.main:app --reload
```

Puis ouvre **http://127.0.0.1:8000** dans ton navigateur. 🎉

`--reload` relance le serveur tout seul quand tu modifies un fichier. Pour arrêter : **Ctrl + C** dans le terminal.

Autre façon : dans VS Code, touche **F5** (configuration « Lancer Docteur PC » déjà prête).

### 5. Première connexion

Au premier lancement, la page te demande de **créer ton compte** (identifiant + mot de passe de 10 caractères minimum). Va ensuite dans **Paramètres** et active la **double authentification** : scanne le QR code avec Google Authenticator ou Microsoft Authenticator.

## Ouvrir la plateforme depuis ton téléphone

**À la maison (même Wi-Fi)** — la double authentification doit être active :
1. Lance le serveur avec : `uvicorn backend.main:app --host 0.0.0.0`
2. Windows demande d'autoriser Python : coche seulement **Réseaux privés**.
3. Dans **Paramètres**, scanne le QR code avec ton téléphone.

**De partout (gratuit et privé, avec Tailscale)** :
1. Installe Tailscale sur le PC et le téléphone (https://tailscale.com/download), même compte.
2. Lance le serveur avec `--host 0.0.0.0` comme ci-dessus.
3. Sur le téléphone : `http://NOM-DU-PC:8000` (le nom est affiché dans l'appli Tailscale).

Tailscale relie tes appareils par un tunnel chiffré : la plateforme n'est **pas** publiée sur internet. Sans double authentification, le serveur refuse tout accès qui ne vient pas du PC lui-même.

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
