# Sentinel-XDR AI

**Détection intelligente d'intrusions réseau par Machine Learning et Deep Learning**

Projet académique EMSI — Cybersécurité, 5ᵉ année (2026).

Sentinel-XDR AI est un prototype défensif de NIDS (Network Intrusion Detection System) qui identifie des flux réseau légitimes, des attaques et des anomalies à partir de caractéristiques tabulaires. Il compare cinq méthodes de détection sur UNSW-NB15, présente les résultats dans un tableau de bord local et explique les décisions de XGBoost grâce à TreeSHAP.

[Installation détaillée](INSTALLATION.md) · [Description GitHub](DESCRIPTION.md) · [Publication du dépôt](PUBLICATION_GITHUB.md)

## Fonctionnalités

- Analyse de fichiers CSV de flux compatibles UNSW-NB15 (jusqu'à 30 000 lignes et 5 Mio).
- Démonstration synthétique et gabarit CSV téléchargeable.
- Classification binaire normal/attaque, identification de familles d'attaques et détection d'anomalies.
- Comparaison de cinq méthodes, par corpus et profil d'évaluation.
- Tableau de bord : alertes, scores, filtres, export et exploration des caractéristiques.
- Mesure de précision, rappel, FPR, F1, PR-AUC et latence sur les benchmarks fournis.
- Matrice de confusion et nombre d'erreurs pour les CSV étiquetés (`label` ou `attack_cat`).
- Explication locale TreeSHAP du score binaire XGBoost, exprimée en contributions aux log-odds ; pas d'attribution SHAP fictive aux anomalies.
- API FastAPI documentée et interface web HTML/CSS/JavaScript ; interface Streamlit facultative.
- Modèles préentraînés fournis : aucun entraînement ni GPU nécessaire pour lancer la démonstration.

## Démarrage rapide

Prérequis : Git, Python **3.12 ou 3.13** (3.12 recommandé), connexion Internet pour télécharger les dépendances.

> Ce dépôt GitHub public est accessible sous le compte `Zakaria-tlb`.

### Windows — PowerShell

```powershell
git clone https://github.com/Zakaria-tlb/sentiel_xdr_ia.git
cd sentiel_xdr_ia
.\launch_windows.bat
```

Le lanceur crée ou réutilise `.venv`, installe les dépendances et ouvre la bonne interface dans le navigateur. Il utilise le port 8001 ou un port libre en cas de conflit. L'adresse exacte s'affiche dans la console. Garde le terminal ouvert ; Ctrl+C arrête le serveur.

### Linux / macOS

```bash
git clone https://github.com/Zakaria-tlb/sentiel_xdr_ia.git
cd sentiel_xdr_ia
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python start_local.py
```

Si Python 3.13 est installé à la place, remplace `python3.12` par `python3.13`.

### Accès

- Tableau de bord : `http://127.0.0.1:8001/` par défaut.
- Documentation interactive : `http://127.0.0.1:8001/docs`.
- Vérification : `http://127.0.0.1:8001/api/health`.

Utilise le port réel affiché dans le terminal s'il diffère. Vérifie le libellé **Interface v4** dans la barre latérale.

Pour une installation manuelle, Docker, Streamlit et le dépannage : [INSTALLATION.md](INSTALLATION.md).

## Architecture

```mermaid
flowchart LR
    A[CSV de flux ou démo] --> B[Interface web]
    B --> C[API FastAPI]
    C --> D[Validation et prétraitement]
    D --> E[Moteur de détection]
    F[Modèles préentraînés] --> E
    E --> G[Scores et classes]
    E --> H[TreeSHAP pour XGBoost]
    G --> I[Alertes et métriques]
    H --> I
    I --> B
```

L'interface d'analyse utilise le corpus officiel ; XGBoost et le mode hybride utilisent le profil SOC. L'onglet de comparaison permet de consulter les deux corpus et leurs profils disponibles.

| Méthode | Approche | Rôle |
|---|---|---|
| Régression logistique | Supervisée | Référence de comparaison |
| XGBoost | Supervisée | Détection et classification par arbres boostés |
| Isolation Forest | Non supervisée | Détection de comportements atypiques |
| MLP (PyTorch) | Deep Learning supervisé | Classification par réseau neuronal tabulaire |
| XGBoost + Isolation Forest | Hybride | Évaluation de l'apport d'une cascade d'anomalies |

Le MLP est entraîné avec PyTorch ; ses poids sont exportés pour une inférence NumPy. TreeSHAP est calculé via les contributions natives de XGBoost.

## Dataset et protocole

Le dataset [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) est étudié à travers deux corpus **séparés** :

| Corpus | Taille initiale | Test |
|---|---:|---:|
| Partition officielle | 257 673 flux | 82 332 flux |
| Corpus complet | 2 540 044 flux | 258 835 flux |

Le train officiel original comporte 175 341 lignes. Le script vérifie les rôles des CSV par leur taille, retire du train les profils de caractéristiques exacts communs au test et crée des groupes distincts pour l'entraînement, la validation et l'arrêt anticipé. Sur le corpus complet, la séparation est réalisée par groupes de caractéristiques identiques, avec gestion des chevauchements de frontières. Les seuils SOC sont établis sur validation, sans utiliser les étiquettes du test pour les régler.

Les deux corpus proviennent des mêmes captures de laboratoire : ils ne constituent pas deux validations externes indépendantes. Les résultats sont documentés dans les JSON embarqués.

## Résultats expérimentaux

Résultats XGBoost issus des fichiers `artifacts/*/benchmark.json` :

| Corpus / profil | Accuracy | Précision des alertes | Rappel | FPR |
|---|---:|---:|---:|---:|
| Officiel / SOC | 92,70 % | 92,71 % | 94,14 % | 9,07 % |
| Complet / Comparatif | 99,39 % | 98,11 % | 97,12 % | 0,276 % |

La précision des alertes (TP / (TP + FP)) n'est pas l'accuracy. Le FPR est la proportion de flux réellement normaux signalés par erreur. Le plafond de 2 % visé sur validation SOC n'est pas garanti en test.

**Conclusion expérimentale :** Isolation Forest n'a ajouté aucune attaque détectée en cascade dans les conditions auditées. Il reste disponible comme détecteur d'anomalies indépendant ; le score de percentile n'est pas une probabilité d'attaque.

Les résultats sont des mesures historiques sur UNSW-NB15, pas des garanties de performances en production.

## Utilisation

1. Lance l'application et ouvre l'onglet **Analyser**.
2. Sélectionne une méthode (par exemple XGBoost).
3. Lance une démo synthétique ou télécharge le gabarit CSV, puis importe un fichier compatible.
4. Examine les alertes, le score et les contributions TreeSHAP lorsqu'elles sont disponibles.
5. Sur un CSV étiqueté, consulte les faux positifs et la matrice d'erreurs. Sans étiquette, ces erreurs ne sont pas mesurables.
6. Consulte l'onglet **Comparer** pour confronter les approches, les profils et les corpus. Exporte les résultats si nécessaire.

Pour une évaluation académique, utilise un échantillon du test officiel (non utilisé à l'entraînement), avec les colonnes d'étiquettes conservées. La démo synthétique n'est pas une mesure de performance.

## Technologies

Python · FastAPI · Uvicorn · HTML/CSS/JavaScript · Streamlit (optionnel) · pandas · NumPy · scikit-learn · XGBoost · PyTorch (entraînement) · joblib · Docker (optionnel).

## Organisation du dépôt

```text
sentiel_xdr_ia/
├── README.md
├── DESCRIPTION.md
├── INSTALLATION.md
├── PUBLICATION_GITHUB.md
├── .gitignore
├── app.py                    # API et traitement des CSV
├── engine.py                 # Inférence et explicabilité
├── start_local.py            # Démarrage local, port libre et vérification v4
├── launch_windows.bat        # Lanceur Windows
├── streamlit_app.py          # Interface facultative
├── train.py                  # Réentraînement des modèles
├── train_precision.py        # Calibrage des profils SOC
├── requirements.txt
├── requirements-train.txt
├── requirements-streamlit.txt
├── artifacts/
│   ├── official/             # Modèles et métriques officielles
│   └── full/                 # Modèles et métriques du corpus complet
├── static/                   # Interface principale
├── tests/                    # Tests locaux
└── Dockerfile
```

## Réentraînement, tests et données

Les modèles nécessaires à l'inférence sont inclus dans `artifacts/`. Les CSV du dataset ne sont pas redistribués. Les commandes facultatives de réentraînement et de tests se trouvent dans [INSTALLATION.md](INSTALLATION.md).

## Limites et sécurité

- Prototype NIDS hors ligne sur caractéristiques de flux ; il ne capture pas de PCAP, ne réalise pas de blocage automatique et ne constitue pas un XDR de production.
- Un CSV NetFlow quelconque n'est pas directement compatible sans extraction des caractéristiques attendues.
- L'application est locale par défaut, sans authentification publique. Ne pas l'exposer à Internet sans architecture de sécurité adaptée.
- Les fichiers importés sont traités localement par l'application et ne sont pas persistés par celle-ci. N'importe que des données autorisées.
- Les bundles joblib doivent provenir d'une source de confiance. N'exécute pas un bundle modifié par une source inconnue.

## Auteurs

- **Zakaria TALBAOUI** — Données et intelligence artificielle.
- **Zakaria ELYOUBI** — Intégration.

École Marocaine des Sciences de l'Ingénieur (EMSI).

## Références

- [UNSW-NB15 – University of New South Wales](https://research.unsw.edu.au/projects/unsw-nb15-dataset).
- N. Moustafa et J. Slay, UNSW-NB15, MilCIS 2015 et Information Security Journal 2016.

Aucune licence de redistribution du code n'est ajoutée automatiquement. Les droits et conditions des données et dépendances restent ceux de leurs titulaires.
