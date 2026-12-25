# Installation et exécution

[Retour au README](README.md)

## 1. Prérequis

- Git et CPython 3.12 ou 3.13 (64 bits recommandé).
- Connexion Internet pour installer les paquets ; aucune connexion externe nécessaire pour l'inférence locale.
- CPU et espace disque suffisants pour les bibliothèques et les modèles fournis. GPU non requis.
- Tous les fichiers du projet, notamment `artifacts/official/` et `artifacts/full/`.

Les versions des dépendances sont fixées dans `requirements.txt` pour la compatibilité avec les modèles sérialisés. Ne pas remplacer arbitrairement les versions de scikit-learn, XGBoost ou joblib.

## 2. Cloner le projet

```bash
git clone https://github.com/Zakaria-tlb/sentiel_xdr_ia.git
cd sentiel_xdr_ia
```

Le dépôt public est accessible à cette adresse.

On peut aussi utiliser **Code > Download ZIP** puis extraire l'archive intégralement.

## 3. Windows

### Démarrage automatique (PowerShell)

```powershell
.\launch_windows.bat
```

Le script se place dans son dossier, sélectionne Python 3.13 puis 3.12 si nécessaire, crée `.venv`, installe les paquets et lance l'interface. Il vérifie la version v4 avant d'ouvrir le navigateur.

### Démarrage manuel sans activation PowerShell

```powershell
py -0p
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe start_local.py
```

Si seul Python 3.13 est installé, utilise `py -3.13 -m venv .venv`. L'utilisation directe de l'interpréteur de l'environnement évite de modifier la stratégie d'exécution PowerShell.

## 4. Linux et macOS

Depuis le répertoire du projet :

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python start_local.py
```

Adapte à `python3.13` si nécessaire. Sur certaines distributions Linux, le paquet venv correspondant à la version de Python doit être installé. XGBoost peut nécessiter une bibliothèque d'exécution OpenMP adaptée à la plateforme.

## 5. Accès à l'interface et à l'API

Le lanceur affiche l'adresse réelle. Par défaut :

- Interface principale : http://127.0.0.1:8001/
- Documentation API (Swagger) : http://127.0.0.1:8001/docs
- Santé : http://127.0.0.1:8001/api/health

Le port 8001 est préféré et un port libre est sélectionné automatiquement en cas de conflit. Garde le terminal ouvert ; arrête l'application avec Ctrl+C.

Vérification depuis PowerShell (adapte le port) :

```powershell
Invoke-RestMethod http://127.0.0.1:8001/api/health
```

Depuis Linux/macOS :

```bash
curl http://127.0.0.1:8001/api/health
```

Attendu : statut `ok`, build `sentiel-xdr-ia-v4`, présence des benchmarks. Ce contrôle ne vérifie pas à lui seul l'inférence ; lance la démo dans le tableau de bord ensuite.

### Variante : Uvicorn sans lanceur

Dans l'environnement Python activé :

```bash
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Ouvre http://127.0.0.1:8000/ manuellement. Pour cette variante, le port doit être libre.

## 6. Variante facultative : Streamlit

Après activation de l'environnement Python :

```bash
python -m pip install -r requirements-streamlit.txt
python -m streamlit run streamlit_app.py --server.address 127.0.0.1
```

Adresse habituelle : http://127.0.0.1:8501/. L'interface principale recommandée reste celle de FastAPI (v4).

## 7. Variante facultative : Docker

Docker doit être démarré. Depuis la racine du dépôt :

```bash
docker build -t sentinel-xdr .
docker run --rm -p 127.0.0.1:8000:8000 sentinel-xdr
```

Ouvre http://127.0.0.1:8000/. Le port du conteneur est publié uniquement sur l'interface locale de l'hôte.

## 8. Réentraîner les modèles (facultatif)

Pour une première utilisation, saute cette étape. Télécharge le dataset depuis sa source universitaire et range les fichiers localement dans le dossier `data/` (ignoré par Git) :

```text
data/
├── official/
│   ├── UNSW_NB15_training-set.csv
│   └── UNSW_NB15_testing-set.csv
└── full/
    ├── UNSW-NB15_1.csv
    ├── UNSW-NB15_2.csv
    ├── UNSW-NB15_3.csv
    └── UNSW-NB15_4.csv
```

Les CSV officiels sont identifiés par leurs nombres de lignes, car certains miroirs inversent leurs noms. Dans l'environnement Python :

```bash
python -m pip install -r requirements-train.txt
python train.py --dataset both --official-dir data/official --full-dir data/full --out artifacts_retrained
python train_precision.py --dataset official --official-dir data/official --out artifacts_retrained
python train_precision.py --dataset full --full-dir data/full --out artifacts_retrained
```

L'entraînement complet peut être coûteux en temps et mémoire ; il ne nécessite pas forcément un GPU. Les nouvelles sorties sont placées dans un dossier distinct pour préserver les modèles livrés. Pour les utiliser, configure `SENTINEL_ARTIFACTS` vers ce dossier puis démarre manuellement Uvicorn (le lanceur automatique utilise volontairement les modèles d'origine).

## 9. Tests locaux

Dans l'environnement Python avec dépendances installées :

```bash
python -m pip install httpx
python tests/false_positives.py
python tests/launcher.py
python tests/smoke.py --with-full
```

Le test de lancement contrôle la bonne interface et le repli vers un autre port. Ne laisse pas un autre serveur de ce projet occuper 8001 pendant le test. Le smoke test vérifie les deux jeux de modèles, les endpoints, les gabarits et les validations CSV. Pour tester un vrai échantillon du test officiel, ajoute `--official-test data/official/UNSW_NB15_testing-set.csv` en vérifiant que ce CSV comporte 82 332 lignes.

## 10. Dépannage

| Problème | Action |
|---|---|
| Python introuvable | Installe Python 3.12 ou 3.13 depuis python.org ; vérifie avec `py -0p` sous Windows. |
| `No matching distribution found` | Vérifie la version, l'architecture et le message pip ; utilise l'interpréteur 64 bits prévu et les versions de dépendances fournies. |
| Ancien environnement cassé | Arrête le projet, renomme `.venv` en `.venv_old` puis relance l'installation. |
| Port occupé ou ancienne interface | Utilise `start_local.py` et l'URL affichée. Vérifie le libellé Interface v4. |
| Modèles manquants | Vérifie que les dossiers `artifacts/official` et `artifacts/full` ont été clonés intégralement. |
| Fichier CSV refusé | Télécharge le gabarit dans l'interface ; respecte les colonnes, 30 000 lignes et 5 Mio maximum. |
| DLL bloquée par une politique Windows | Fais vérifier les paquets et la politique par l'administrateur du poste ; ne désactive pas les protections. |

GitHub distribue les sources et modèles ; GitHub Pages ne peut pas exécuter cette application Python/FastAPI. L'application doit être lancée localement, ou hébergée sur un serveur Python correctement sécurisé.
