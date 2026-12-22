# Résultats du projet SecureCode-AI

Généré le : 2026-12-20T17:26:08.410925+00:00

## Synthèse

| Composant | Statut | Détails |
|---|---|---|
| Backend + intégration | ✅ Passé | 17 tests, 0 échec, 0 erreur, 0 ignoré |
| Frontend | ✅ Passé | TypeScript + build Vite réussi ; seul un avertissement de taille de chunks est présent |
| Benchmark | ✅ Passé | 34 cas, 24 entraînement, 10 test |
| Démonstration | ✅ Passé | Corrections appliquées et 0 CWE après correctif |

## Métriques du benchmark

| Approche | Macro précision | Macro rappel | Macro F1 | Faux positifs | Taux FP |
|---|---:|---:|---:|---:|---:|
| SAST baseline | 1.0000 | 1.0000 | 1.0000 | 0 | 0.0000 |
| ML TF-IDF | 0.8889 | 1.0000 | 0.9333 | 1 | 0.2500 |
| Hybride SAST/ML | 0.8889 | 1.0000 | 0.9333 | 1 | 0.2500 |

## Validation des correctifs

- Correctifs testés : **24**
- Correctifs validés : **24**
- Taux de correction validé : **100.00%**

## Démonstration avant/après

| Phase | CWE détectés | Findings | pytest |
|---|---|---:|---|
| Avant correctif | CWE-78, CWE-89 | 3 | Échec (2 tests échoués, 1 réussi) |
| Après correctif | Aucun | 0 | Réussi (3/3 tests) |

## Limites

Metrics reflect evaluation on the curated NIST SARD / Juliet Java / OWASP Benchmark lab test split for CWE-89, CWE-78, and CWE-79. Automated scanners and small-sample ML classifiers can miss novel dataflows or produce false positives; this tool does not perform an exhaustive security audit.

## Artefacts

- Résultats JSON : [project_results.json](./project_results.json)
- Rapport Markdown : [project_results.md](./project_results.md)