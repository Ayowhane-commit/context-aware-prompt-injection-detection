# V2 Freeze Protocol

1. Use `scripts/00_validate_v2_datasets.py` to verify schema, row counts, duplicate checks, similarity checks, and dataset hashes.
2. Use `scripts/01_run_diagnostic_and_freeze_v2.py` to evaluate the development set and freeze the detector.
3. After freeze, do not change any detector regex pattern, scoring rule, threshold, benign exception, or source code.
4. Use `scripts/02_evaluate_frozen_v2_on_blind_sets.py` only after the frozen detector hash has been recorded.
5. Use `scripts/03_generate_v2_final_tables.py` to produce report-ready tables, Wilson confidence intervals, and McNemar paired-error summaries.
6. If future changes are needed, create a new detector version rather than editing the frozen V2 detector.
