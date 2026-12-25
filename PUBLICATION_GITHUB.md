# Publier Sentinel-XDR AI sur GitHub

## 1. Créer le dépôt

1. Connecte-toi à GitHub et ouvre https://github.com/new.
2. Nom proposé : `sentiel_xdr_ia` (nom du dossier fourni).
3. Copie la description courte de [DESCRIPTION.md](DESCRIPTION.md) dans le champ Description.
4. Choisis Public si tu souhaites rendre le projet accessible à tous et si tu as les droits de diffusion ; sinon choisis Private.
5. Ne coche pas l'initialisation du README, du .gitignore ou d'une licence : les fichiers du projet sont déjà prêts.
6. Clique sur Create repository.

Une licence n'est pas ajoutée sans l'accord des auteurs. Vérifie également les droits de redistribution des modèles et l'absence de données ou secrets confidentiels avant de rendre le dépôt public.

## 2. Envoyer les fichiers

Extrais l'archive complète. Ouvre le terminal **dans le dossier sentiel_xdr_ia** contenant app.py et README.md.

Exemple PowerShell si le dossier se trouve dans Downloads :

```powershell
cd "$HOME\Downloads\sentiel_xdr_ia"
```

Puis, sur Windows, macOS ou Linux (nouveau dépôt vide uniquement) :

```bash
git init
git add .
git status
git commit -m "Initial release: Sentinel-XDR AI"
git branch -M main
git remote add origin https://github.com/Zakaria-tlb/sentiel_xdr_ia.git
git push -u origin main
```

Remplace l'URL par celle affichée par ton dépôt si nécessaire. Git peut demander de renseigner le nom et l'adresse d'auteur avant le premier commit et de s'authentifier sur GitHub pour le push.

Vérifie avec `git status` avant de committer : ne publie pas les environnements virtuels, clés, fichiers .env, jeux de données bruts ou résultats privés. Les modèles `artifacts/official` et `artifacts/full` doivent bien apparaître dans le dépôt pour que les utilisateurs puissent démarrer.

Si le dépôt distant existe déjà et contient des commits, clone-le d'abord et intègre le projet dans cette copie plutôt que de forcer l'écrasement de l'historique.

## 3. Vérifier sur GitHub

Après le push, actualise la page du dépôt et vérifie :

- Le README est rendu automatiquement à la racine.
- INSTALLATION.md et DESCRIPTION.md sont disponibles.
- Les dossiers static et artifacts avec les modèles sont présents.
- Le champ About contient la description et les topics.

## 4. Tester comme un autre utilisateur

Depuis un nouveau dossier, exécute :

```powershell
git clone https://github.com/Zakaria-tlb/sentiel_xdr_ia.git
cd sentiel_xdr_ia
.\launch_windows.bat
```

Sur Linux/macOS, utilise les commandes du [guide d'installation](INSTALLATION.md).

## 5. Mettre le dépôt à jour

Depuis une copie déjà reliée au dépôt distant :

```bash
git status
git add .
git commit -m "Update Sentinel-XDR AI"
git push
```

GitHub héberge ici le code, pas un serveur FastAPI en cours d'exécution. Chaque utilisateur clone le dépôt puis lance l'application sur son poste.
