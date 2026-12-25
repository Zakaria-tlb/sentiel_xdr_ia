# Description du dépôt GitHub

## Nom proposé

`sentiel_xdr_ia`

## Description courte (champ About)

Sentinel-XDR AI | NIDS intelligent hybride sur UNSW-NB15 : XGBoost, Isolation Forest, MLP, TreeSHAP, FastAPI et dashboard SOC pour l'analyse de flux réseau.

## Description détaillée

Sentinel-XDR AI est un prototype académique de détection d'intrusions réseau développé à l'EMSI. Il analyse les caractéristiques de flux réseau, compare des modèles supervisés, non supervisés et Deep Learning, identifie des comportements suspects et explique les alertes XGBoost avec TreeSHAP.

L'évaluation est menée sur deux corpus UNSW-NB15 séparés. Une interface web locale et une API FastAPI permettent de tester les modèles préentraînés, d'importer des CSV, de consulter les alertes et d'évaluer les faux positifs lorsque des étiquettes sont disponibles. La cascade XGBoost + Isolation Forest est évaluée sans prétendre à un gain de détection non observé.

## Topics conseillés

`cybersecurity` · `intrusion-detection` · `nids` · `machine-learning` · `xgboost` · `isolation-forest` · `deep-learning` · `explainable-ai` · `fastapi` · `unsw-nb15` · `soc` · `blue-team`
