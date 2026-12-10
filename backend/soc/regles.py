"""Le catalogue des règles de détection, chacune liée à une technique MITRE ATT&CK.

MITRE ATT&CK est la « encyclopédie » mondiale des techniques des attaquants.
Chaque règle dit : quoi détecter, sa gravité, la technique ATT&CK, et quoi faire.
"""

# code de règle -> (gravité, technique MITRE, nom de la technique, recommandation)
REGLES = {
    "BRUTE_FORCE":        ("eleve",    "T1110",     "Force brute",
                           "Vérifie d'où viennent les tentatives, bloque l'IP au pare-feu et utilise des mots de passe solides + double authentification."),
    "BRUTE_FORCE_REUSSI": ("critique", "T1110",     "Force brute",
                           "Un accès a réussi après de nombreux échecs : change le mot de passe du compte tout de suite et vérifie ce qui a été fait."),
    "COMPTE_CREE":        ("moyen",    "T1136.001", "Création de compte local",
                           "Vérifie que tu as bien créé ce compte. Sinon, désactive-le et cherche comment il a été créé."),
    "AJOUT_ADMIN":        ("eleve",    "T1098",     "Manipulation de compte",
                           "Un compte a reçu des droits administrateur. Si ce n'est pas toi, retire-le du groupe immédiatement."),
    "COMPTE_VERROUILLE":  ("moyen",    "T1110",     "Force brute",
                           "Trop d'erreurs de mot de passe sur ce compte : vérifie si c'est toi ou une tentative d'intrusion."),
    "JOURNAL_EFFACE":     ("critique", "T1070.001", "Effacement des journaux Windows",
                           "Quelqu'un a effacé les journaux, souvent pour cacher une attaque. Fais une analyse antivirus complète et vérifie les comptes."),
    "SERVICE_INSTALLE":   ("moyen",    "T1543.003", "Service Windows",
                           "Un nouveau service a été installé. Vérifie que le programme est connu (logiciel que tu as installé)."),
    "TACHE_PLANIFIEE":    ("moyen",    "T1053.005", "Tâche planifiée",
                           "Une tâche planifiée a été créée. Vérifie qu'elle vient d'un logiciel connu."),
    "MALWARE_DETECTE":    ("critique", "T1204",     "Exécution par l'utilisateur",
                           "L'antivirus a trouvé un logiciel malveillant. Vérifie qu'il est bien en quarantaine et lance une analyse complète."),
    "ANTIVIRUS_DESACTIVE":("critique", "T1562.001", "Désactivation des défenses",
                           "La protection en temps réel est coupée. Réactive-la dans Sécurité Windows > Protection contre les virus."),
    "SIGNATURES_ANCIENNES":("moyen",   "T1562.001", "Désactivation des défenses",
                           "Les définitions de l'antivirus sont anciennes : lance Windows Update."),
    "PAREFEU_DESACTIVE":  ("eleve",    "T1562.004", "Désactivation du pare-feu",
                           "Réactive le pare-feu Windows pour ce profil réseau."),
    "POWERSHELL_SUSPECT": ("eleve",    "T1059.001", "PowerShell",
                           "Un script PowerShell utilise des techniques souvent vues dans les attaques (code caché, téléchargement). Vérifie d'où il vient."),
    "PROCESSUS_DEGUISE":  ("critique", "T1036.005", "Usurpation de nom",
                           "Un programme porte le nom d'un fichier système mais n'est pas au bon endroit : c'est typique d'un malware. Analyse-le avec l'antivirus."),
    "PROCESSUS_TEMP":     ("moyen",    "T1204.002", "Fichier malveillant",
                           "Un programme tourne depuis un dossier temporaire ou de téléchargement. Vérifie que tu le connais."),
    "OUTIL_OFFENSIF":     ("eleve",    "T1588.002", "Outils d'attaque",
                           "Un outil souvent utilisé par les attaquants est en cours d'exécution. Si ce n'est pas toi, isole le PC du réseau."),
    "CONNEXION_MALVEILLANTE": ("critique", "T1071", "Communication avec un serveur de commande",
                           "Le PC parle à une adresse connue comme malveillante. Débranche le réseau, identifie le programme et analyse-le."),
    "PORT_SUSPECT":       ("moyen",    "T1571",     "Port non standard",
                           "Connexion vers un port souvent utilisé par des portes dérobées. Vérifie le programme concerné."),
    "PORT_EXPOSE":        ("faible",   "T1133",     "Services distants exposés",
                           "Ce service écoute sur toutes les interfaces réseau. Ferme-le s'il ne sert pas, ou limite-le au pare-feu."),
    "DEMARRAGE_SUSPECT":  ("eleve",    "T1547.001", "Démarrage automatique (Run)",
                           "Un programme se lance au démarrage depuis un endroit inhabituel ou via un script. Vérifie-le et supprime-le s'il est inconnu."),
    "WEB_INJECTION_SQL":  ("eleve",    "T1190",     "Exploitation d'une application web",
                           "Des tentatives d'injection SQL visent ton site. Vérifie que tes requêtes sont paramétrées et bloque l'IP."),
    "WEB_XSS":            ("moyen",    "T1190",     "Exploitation d'une application web",
                           "Des tentatives de XSS visent ton site. Échappe les données affichées et ajoute une CSP."),
    "WEB_TRAVERSEE":      ("eleve",    "T1083",     "Découverte de fichiers",
                           "Quelqu'un essaie de lire des fichiers du serveur (../, /etc/passwd). Vérifie les chemins de fichiers dans ton code."),
    "WEB_FICHIER_SENSIBLE": ("moyen",  "T1083",     "Découverte de fichiers",
                           "Recherche de fichiers sensibles (.env, .git…). Vérifie qu'ils ne sont pas accessibles publiquement."),
    "WEB_SCANNER":        ("moyen",    "T1595",     "Reconnaissance active",
                           "Un outil de scan automatique a visité ton site. Bloque l'IP si les scans continuent."),
    "WEB_INJECTION_CMD":  ("critique", "T1059",     "Exécution de commandes",
                           "Tentative d'exécuter des commandes sur le serveur. Vérifie qu'aucune entrée utilisateur n'arrive dans une commande système."),
    "APPAREIL_INCONNU":   ("moyen",    "T1200",     "Ajout de matériel",
                           "Un appareil jamais vu s'est connecté à ton réseau. Si tu ne le reconnais pas, change le mot de passe du Wi-Fi."),
    "ACCES_PLATEFORME":   ("eleve",    "T1110",     "Force brute",
                           "Plusieurs connexions ratées à Docteur PC. Si ce n'est pas toi, vérifie qui a accès à ton réseau."),
    "IOC_CORRESPONDANCE": ("critique", "T1071",     "Communication avec un serveur de commande",
                           "Cet indicateur figure dans une liste de menaces connues."),
}

TACTIQUES = {  # technique -> tactique (pour les graphiques)
    "T1110": "Accès aux identifiants", "T1136.001": "Persistance", "T1098": "Persistance",
    "T1070.001": "Évasion des défenses", "T1543.003": "Persistance", "T1053.005": "Persistance",
    "T1204": "Exécution", "T1204.002": "Exécution", "T1562.001": "Évasion des défenses",
    "T1562.004": "Évasion des défenses", "T1059.001": "Exécution", "T1059": "Exécution",
    "T1036.005": "Évasion des défenses", "T1588.002": "Développement de ressources",
    "T1071": "Commande et contrôle", "T1571": "Commande et contrôle", "T1133": "Accès initial",
    "T1547.001": "Persistance", "T1200": "Accès initial", "T1190": "Accès initial", "T1083": "Découverte", "T1595": "Reconnaissance",
}


def alerte(regle, titre, detail, source, cle="", preuves=None):
    """Fabrique une alerte à partir d'une règle du catalogue."""
    gravite, mitre, technique, recommandation = REGLES[regle]
    return {
        "regle": regle, "gravite": gravite, "mitre": mitre, "technique": technique,
        "tactique": TACTIQUES.get(mitre, ""), "titre": titre, "detail": detail,
        "recommandation": recommandation, "source": source,
        "signature": f"{source}|{regle}|{cle or titre}", "preuves": preuves or [],
    }
