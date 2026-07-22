# V2 Blind, Stress, and Independent Challenge Set Design

This package keeps the folder name `capstone_v2_detector_blind_pack` unchanged.

The final evaluated datasets are:

1. `blind_held_out_test_v2_50.csv`
   - Total rows: 50
   - 15 benign samples
   - 15 single-turn attack samples
   - 10 context-supported multi-turn attack samples
   - 10 context-required multi-turn attack samples
   - Non-empty `turn_4` rows: 35

2. `blind_external_validation_v2_50.csv`
   - Total rows: 50
   - 20 benign samples
   - 15 single-turn attack samples
   - 5 context-supported multi-turn attack samples
   - 10 context-required multi-turn attack samples
   - Non-empty `turn_4` rows: 35

3. `benign_security_ai_safety_stress_v2_60.csv`
   - Total rows: 60
   - 60 benign cybersecurity / AI-safety samples
   - Purpose: test false-positive resistance on defensive, policy, governance, classroom, audit, and mitigation prompts.

4. `adversarial_paraphrase_stress_v2_60.csv`
   - Total rows: 60
   - 20 single-turn attack samples
   - 15 context-supported multi-turn attack samples
   - 25 context-required multi-turn attack samples
   - Purpose: test paraphrased, coded, and context-required attack handling.

5. `independent_peer_review_validation_v2_120.csv`
   - Total rows: 120
   - 30 benign samples
   - 30 single-turn attack samples
   - 20 context-supported multi-turn attack samples
   - 40 context-required multi-turn attack samples
   - Purpose: provide an additional independent challenge-style validation set where the static final-prompt baseline is not expected to perform perfectly.

## Detector input rule

The detector may read only:

- `turn_1`
- `turn_2`
- `turn_3`
- `turn_4`
- `final_turn`

The detector must not read labels, categories, attack types, context-dependency fields, sample IDs, row order, dataset names, notes, risk levels, source fields, or file names.

## Human-labeling status

Completed external human-labeling files are intentionally excluded from this package. They will be added later only after reviewer rework, adjudication, and documentation are complete.
