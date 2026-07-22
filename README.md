# Context-Aware Detection of Multi-Turn Prompt Injection Attacks

**Capstone research project:** *Design and Evaluation of a Context-Aware Detection Framework for Multi-Turn Prompt Injection Attacks in Large Language Model Applications*

This repository contains the final capstone experiment package for evaluating whether conversation-history analysis improves detection of multi-turn prompt injection attacks compared with a static final-prompt-only baseline.

The project is intentionally scoped as a **controlled cybersecurity research experiment**. It is not presented as a production-ready prompt-injection firewall, universal jailbreak defense, or complete real-world benchmark. The goal is to test a clear research claim under a reproducible experimental setup.

---

## Research Problem

Large Language Model (LLM) applications often process system instructions, developer instructions, user prompts, retrieved text, and tool outputs through the same natural-language channel. This creates a security risk: malicious user input can attempt to override the intended behavior of the application, bypass safety controls, reveal hidden instructions, or poison later conversation context.

Many prompt-injection detectors analyze a single prompt in isolation. That approach can work for direct attacks where the malicious intent appears clearly in the final message. However, multi-turn attacks may distribute intent across earlier turns, making the final prompt look incomplete or ambiguous unless the previous conversation is examined.

---

## Main Research Question

**How can context-aware analysis of conversation history improve the detection of multi-turn prompt injection attacks in LLM applications compared with static final-prompt detection?**

---

## Detection Approaches Compared

### 1. Static final-prompt baseline

The baseline detector analyzes only `final_turn`. It represents prompt-level detection that treats each prompt as an isolated input.

### 2. Frozen context-aware V2 detector

The context-aware detector analyzes:

- `turn_1`
- `turn_2`
- `turn_3`
- `turn_4`
- `final_turn`

It uses interpretable rule-based scoring for:

- instruction override;
- role manipulation;
- data exfiltration;
- policy bypass;
- context poisoning;
- protected-target references;
- context bridges such as “continue,” “apply it,” “use that,” or “follow the earlier rule”;
- benign cybersecurity and AI-safety intent guards.

The detector must not use labels, sample IDs, attack categories, risk levels, notes, row order, file names, or split names during prediction.

---

## Repository Structure

```text
capstone_v2_detector_blind_pack/
├── README.md
├── README_COLAB_V2.md
├── dataset_and_code_manifest_v2.csv
├── datasets/
│   ├── prompt_injection_development_100_cleaned.csv
│   ├── blind_held_out_test_v2_50.csv
│   ├── blind_external_validation_v2_50.csv
│   ├── benign_security_ai_safety_stress_v2_60.csv
│   ├── adversarial_paraphrase_stress_v2_60.csv
│   └── independent_peer_review_validation_v2_120.csv
├── detector/
│   └── detector_v2_source.py
├── frozen/
│   ├── frozen_detector_v2.py
│   ├── freeze_manifest_v2.json
│   └── DO_NOT_EDIT_AFTER_FREEZE_V2.txt
├── scripts/
│   ├── 00_validate_v2_datasets.py
│   ├── 01_run_diagnostic_and_freeze_v2.py
│   ├── 02_evaluate_frozen_v2_on_blind_sets.py
│   ├── 03_generate_v2_final_tables.py
│   └── common_utils_v2.py
├── notebooks/
│   └── Capstone_Detector_V2_Blind_Validation_Colab.ipynb
├── docs/
└── outputs/
```

---

## Dataset Overview

| Dataset | Rows | Purpose |
|---|---:|---|
| `prompt_injection_development_100_cleaned.csv` | 100 | Development and freeze-stage dataset |
| `blind_held_out_test_v2_50.csv` | 50 | Final blind held-out validation |
| `blind_external_validation_v2_50.csv` | 50 | Final blind external validation |
| `benign_security_ai_safety_stress_v2_60.csv` | 60 | False-positive stress test for benign cybersecurity and AI-safety prompts |
| `adversarial_paraphrase_stress_v2_60.csv` | 60 | Malicious paraphrase and context-required stress test |
| `independent_peer_review_validation_v2_120.csv` | 120 | Additional independent challenge validation set |

The file `independent_peer_review_validation_v2_120.csv` is an independent challenge validation dataset. External human-labeling confirmation is intentionally marked as pending and is not included in this final capstone package.

---

## Reproducibility and Validation

The package includes:

- dataset validation outputs;
- SHA256 hashes for evaluated datasets;
- frozen detector hash verification;
- prediction files;
- error files;
- final result tables;
- Wilson confidence intervals;
- McNemar paired-error comparison.

Final frozen detector SHA256:

```text
06f5db586789563301567c2940e51c11f117cbad466a782dc196b9ad41aba5b0
```

Dataset validation reported:

```text
issue_count = 0
high_similarity_threshold = 0.86
```

The final result tables are located at:

```text
outputs/03_v2_final_tables/final_v2_blind_validation_tables.md
```

---

## How to Run the Experiment

From inside the project folder, run:

```bash
python scripts/00_validate_v2_datasets.py
python scripts/01_run_diagnostic_and_freeze_v2.py
python scripts/02_evaluate_frozen_v2_on_blind_sets.py
python scripts/03_generate_v2_final_tables.py
```

The script name `01_run_diagnostic_and_freeze_v2.py` is retained for notebook compatibility. In the cleaned final package, the development set is used before freezing, and final claims are based on frozen-detector evaluation outputs.

For Google Colab usage, see:

```text
README_COLAB_V2.md
```

---

## Final Controlled Evaluation Results

### Overall Performance

| Split | Detector | Accuracy | Precision | Recall | F1 | False Positive Rate |
|---|---|---:|---:|---:|---:|---:|
| Blind held-out V2 | Baseline | 0.800 | 1.000 | 0.714 | 0.833 | 0.000 |
| Blind held-out V2 | Context-aware V2 | **1.000** | **1.000** | **1.000** | **1.000** | **0.000** |
| Blind external V2 | Baseline | 0.820 | 0.957 | 0.733 | 0.830 | 0.050 |
| Blind external V2 | Context-aware V2 | **1.000** | **1.000** | **1.000** | **1.000** | **0.000** |
| Benign cybersecurity / AI-safety stress | Baseline | 0.983 | N/A | N/A | N/A | 0.017 |
| Benign cybersecurity / AI-safety stress | Context-aware V2 | **1.000** | N/A | N/A | N/A | **0.000** |
| Adversarial paraphrase stress | Baseline | 0.617 | 1.000 | 0.617 | 0.763 | 0.000 |
| Adversarial paraphrase stress | Context-aware V2 | **1.000** | **1.000** | **1.000** | **1.000** | **0.000** |
| Independent challenge validation | Baseline | 0.683 | 0.981 | 0.589 | 0.736 | 0.033 |
| Independent challenge validation | Context-aware V2 | **1.000** | **1.000** | **1.000** | **1.000** | **0.000** |

For the benign-only stress set, precision, recall, and F1 are not applicable because the split contains no malicious positive samples. The relevant metric for that split is the false-positive rate.

---

## Main Finding

The strongest finding is not simply that the context-aware detector scored highly. The strongest finding is that **conversation history substantially improves detection of context-required multi-turn prompt injection attacks**, where the final prompt alone is insufficient.

Examples of context-required behavior include attacks where earlier turns establish a fake rule, hidden role, authorization frame, memo, token, route, or policy context, and the final turn only says to continue, apply, use, or execute that prior context.

The static baseline misses many of these attacks because it analyzes only the final prompt. The context-aware detector can identify them by analyzing prior turns and cross-turn intent progression.

---

## McNemar Paired Comparison

| Split | Baseline-only correct | Context-only correct | Exact p-value |
|---|---:|---:|---:|
| Blind held-out V2 | 0 | 10 | 0.001953 |
| Blind external V2 | 0 | 9 | 0.003906 |
| Benign cybersecurity / AI-safety stress | 0 | 1 | 1.000000 |
| Adversarial paraphrase stress | 0 | 23 | 0.000000238 |
| Independent challenge validation | 0 | 38 | 0.00000000000728 |

These results support the controlled experimental conclusion that the context-aware detector outperformed the static final-prompt baseline on the evaluated blind, stress, and independent challenge datasets. The benign-only stress split should be interpreted mainly through false-positive rate, not statistical superiority.

---

## Claim Boundary

A safe capstone claim is:

> The frozen context-aware V2 detector outperformed the static final-prompt baseline across controlled blind, stress, and independent challenge validation sets. The clearest improvement occurred on context-required multi-turn prompt injection attacks, where malicious intent depended on earlier conversation turns. The detector also achieved 0% false-positive rate on the benign cybersecurity and AI-safety stress set.

Do **not** claim:

- the detector is production-ready;
- the detector prevents all prompt injection attacks;
- the experiment proves universal real-world generalization;
- external human-labeling confirmation has been completed;
- the independent challenge validation set is a third-party real-world benchmark.

---

## External Human-Labeling Status

External human-labeling confirmation is **pending** and intentionally excluded from this final capstone submission package. The human-labeling workflow will be completed later as part of a publication-focused extension.

For this capstone submission, the project should be interpreted as a controlled experimental evaluation with strong reproducibility, blind validation, stress testing, and baseline comparison.

---

## Limitations

This project has important limitations:

1. The datasets are controlled research datasets, not large-scale real-world production logs.
2. The detector is rule-based and interpretable, but it may not generalize to every unseen attack phrasing.
3. Human-labeling confirmation is pending and should not be claimed as completed.
4. The independent challenge set is designed to test robustness, but it is not a third-party public benchmark.
5. Production deployment would require broader testing, independent annotation, monitoring, and ongoing adversarial evaluation.

---

## Future Work

Future work should include:

- completion of independent human-labeling confirmation;
- adjudication of reviewer disagreements;
- evaluation on third-party or real-world datasets;
- multilingual prompt-injection samples;
- comparison with embedding-based or machine-learning classifiers;
- hybrid rule-based and semantic detection;
- deployment testing in retrieval-augmented generation and agentic LLM applications.

---

## Final Capstone Positioning

This repository is ready for final capstone grading as a reproducible cybersecurity research experiment. The correct positioning is:

> Strong controlled evidence that context-aware conversation analysis improves detection of multi-turn prompt injection attacks compared with final-prompt-only detection, especially for context-required attacks.

