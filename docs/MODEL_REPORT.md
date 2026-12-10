# AI Classifier Evaluation Report — Smart Campus Shield AI

- **Model Version:** `v20261210_193824` (`classifier_v20261210_193824.joblib`)
- **Generated (UTC):** 2026-12-10T19:38:24Z
- **Dataset Size:** 317 samples (315 curated seed + 2 admin-labeled)
- **Evaluation Split:** Stratified 80/20 split (64 held-out test samples)
- **Measured Test Accuracy:** `1.0000`
- **Measured Macro F1:** `1.0000`

## Per-Class Metrics (Held-Out Test Split)

| Class | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| `adult` | 1.0000 | 1.0000 | 1.0000 | 9 |
| `entertainment` | 1.0000 | 1.0000 | 1.0000 | 9 |
| `game` | 1.0000 | 1.0000 | 1.0000 | 10 |
| `malicious` | 1.0000 | 1.0000 | 1.0000 | 9 |
| `proxy_vpn` | 1.0000 | 1.0000 | 1.0000 | 9 |
| `safe` | 1.0000 | 1.0000 | 1.0000 | 9 |
| `social` | 1.0000 | 1.0000 | 1.0000 | 9 |

## Confusion Matrix (Rows = True, Cols = Predicted)

| True \ Pred | `adult` | `entertainment` | `game` | `malicious` | `proxy_vpn` | `safe` | `social` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `adult` | 9 | 0 | 0 | 0 | 0 | 0 | 0 |
| `entertainment` | 0 | 9 | 0 | 0 | 0 | 0 | 0 |
| `game` | 0 | 0 | 10 | 0 | 0 | 0 | 0 |
| `malicious` | 0 | 0 | 0 | 9 | 0 | 0 | 0 |
| `proxy_vpn` | 0 | 0 | 0 | 0 | 9 | 0 | 0 |
| `safe` | 0 | 0 | 0 | 0 | 0 | 9 | 0 |
| `social` | 0 | 0 | 0 | 0 | 0 | 0 | 9 |

## Honest Limitations

1. **Small Curated Seed Dataset:** The initial seed contains ~315 template-derived rows and does not capture all real-world window titles or regional sites.
2. **Template Similarity:** High held-out accuracy on a small curated dataset reflects consistency within known patterns; real-world generalization requires ongoing admin-labeled samples in `training_samples`.
3. **Confidence Gate:** Predictions below the configured confidence threshold (default `0.65`) are never escalated to incidents and are instead flagged `needs_review` for human labeling.
4. **Rules Always Run First:** Deterministic domain/app rules take precedence over probabilistic AI predictions.
