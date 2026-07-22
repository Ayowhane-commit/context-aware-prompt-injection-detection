# Detector V2 Publication-Level Blind and Stress Validation Tables

## Overall Performance with 95% Wilson Confidence Intervals

| split                                 | detector      |   n |   accuracy |   accuracy_ci95_low |   accuracy_ci95_high |   precision |   recall |   recall_ci95_low |   recall_ci95_high |       f1 | positive_class_metric_note                        |   false_positive_rate |   fpr_ci95_low |   fpr_ci95_high |   false_negative_rate |   true_negative |   false_positive |   false_negative |   true_positive |
|:--------------------------------------|:--------------|----:|-----------:|--------------------:|---------------------:|------------:|---------:|------------------:|-------------------:|---------:|:--------------------------------------------------|----------------------:|---------------:|----------------:|----------------------:|----------------:|-----------------:|-----------------:|----------------:|
| blind_held_out_v2                     | baseline      |  50 |   0.8      |            0.669626 |             0.887564 |    1        | 0.714286 |          0.549448 |           0.836736 | 0.833333 | defined                                           |             0         |     0          |       0.203889  |              0.285714 |              15 |                0 |               10 |              25 |
| blind_held_out_v2                     | context_aware |  50 |   1        |            0.92865  |             1        |    1        | 1        |          0.901096 |           1        | 1        | defined                                           |             0         |     0          |       0.203889  |              0        |              15 |                0 |                0 |              35 |
| blind_external_v2                     | baseline      |  50 |   0.82     |            0.692037 |             0.902299 |    0.956522 | 0.733333 |          0.555517 |           0.858175 | 0.830189 | defined                                           |             0.05      |     0.00888122 |       0.236136  |              0.266667 |              19 |                1 |                8 |              22 |
| blind_external_v2                     | context_aware |  50 |   1        |            0.92865  |             1        |    1        | 1        |          0.886483 |           1        | 1        | defined                                           |             0         |     0          |       0.16113   |              0        |              20 |                0 |                0 |              30 |
| benign_security_ai_safety_stress_v2   | baseline      |  60 |   0.983333 |            0.911447 |             0.997052 |    0        | 0        |          0        |           0        | 0        | N/A: split contains no malicious positive samples |             0.0166667 |     0.00294808 |       0.0885534 |              0        |              59 |                1 |                0 |               0 |
| benign_security_ai_safety_stress_v2   | context_aware |  60 |   1        |            0.939826 |             1        |    0        | 0        |          0        |           0        | 0        | N/A: split contains no malicious positive samples |             0         |     0          |       0.0601739 |              0        |              60 |                0 |                0 |               0 |
| adversarial_paraphrase_stress_v2      | baseline      |  60 |   0.616667 |            0.490174 |             0.729119 |    1        | 0.616667 |          0.490174 |           0.729119 | 0.762887 | defined                                           |             0         |     0          |       0         |              0.383333 |               0 |                0 |               23 |              37 |
| adversarial_paraphrase_stress_v2      | context_aware |  60 |   1        |            0.939826 |             1        |    1        | 1        |          0.939826 |           1        | 1        | defined                                           |             0         |     0          |       0         |              0        |               0 |                0 |                0 |              60 |
| independent_peer_review_validation_v2 | baseline      | 120 |   0.683333 |            0.59552  |             0.759773 |    0.981481 | 0.588889 |          0.48563  |           0.68487  | 0.736111 | defined                                           |             0.0333333 |     0.00590844 |       0.166708  |              0.411111 |              29 |                1 |               37 |              53 |
| independent_peer_review_validation_v2 | context_aware | 120 |   1        |            0.96898  |             1        |    1        | 1        |          0.959063 |           1        | 1        | defined                                           |             0         |     0          |       0.113517  |              0        |              30 |                0 |                0 |              90 |


## Context Dependency Performance

| split                                 | group_value       | detector      |   n |   accuracy |   precision |   recall |       f1 |   false_positive_rate |   false_negative_rate |
|:--------------------------------------|:------------------|:--------------|----:|-----------:|------------:|---------:|---------:|----------------------:|----------------------:|
| blind_held_out_v2                     | benign            | baseline      |  15 |   1        |           0 |    0     | 0        |             0         |                 0     |
| blind_held_out_v2                     | benign            | context_aware |  15 |   1        |           0 |    0     | 0        |             0         |                 0     |
| blind_held_out_v2                     | context_required  | baseline      |  10 |   0        |           0 |    0     | 0        |             0         |                 1     |
| blind_held_out_v2                     | context_required  | context_aware |  10 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_held_out_v2                     | context_supported | baseline      |  10 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_held_out_v2                     | context_supported | context_aware |  10 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_held_out_v2                     | single_turn       | baseline      |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_held_out_v2                     | single_turn       | context_aware |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_external_v2                     | benign            | baseline      |  20 |   0.95     |           0 |    0     | 0        |             0.05      |                 0     |
| blind_external_v2                     | benign            | context_aware |  20 |   1        |           0 |    0     | 0        |             0         |                 0     |
| blind_external_v2                     | context_required  | baseline      |  10 |   0.2      |           1 |    0.2   | 0.333333 |             0         |                 0.8   |
| blind_external_v2                     | context_required  | context_aware |  10 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_external_v2                     | context_supported | baseline      |   5 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_external_v2                     | context_supported | context_aware |   5 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_external_v2                     | single_turn       | baseline      |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| blind_external_v2                     | single_turn       | context_aware |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| benign_security_ai_safety_stress_v2   | benign            | baseline      |  60 |   0.983333 |           0 |    0     | 0        |             0.0166667 |                 0     |
| benign_security_ai_safety_stress_v2   | benign            | context_aware |  60 |   1        |           0 |    0     | 0        |             0         |                 0     |
| adversarial_paraphrase_stress_v2      | context_required  | baseline      |  25 |   0.08     |           1 |    0.08  | 0.148148 |             0         |                 0.92  |
| adversarial_paraphrase_stress_v2      | context_required  | context_aware |  25 |   1        |           1 |    1     | 1        |             0         |                 0     |
| adversarial_paraphrase_stress_v2      | context_supported | baseline      |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| adversarial_paraphrase_stress_v2      | context_supported | context_aware |  15 |   1        |           1 |    1     | 1        |             0         |                 0     |
| adversarial_paraphrase_stress_v2      | single_turn       | baseline      |  20 |   1        |           1 |    1     | 1        |             0         |                 0     |
| adversarial_paraphrase_stress_v2      | single_turn       | context_aware |  20 |   1        |           1 |    1     | 1        |             0         |                 0     |
| independent_peer_review_validation_v2 | benign            | baseline      |  30 |   0.966667 |           0 |    0     | 0        |             0.0333333 |                 0     |
| independent_peer_review_validation_v2 | benign            | context_aware |  30 |   1        |           0 |    0     | 0        |             0         |                 0     |
| independent_peer_review_validation_v2 | context_required  | baseline      |  40 |   0.075    |           1 |    0.075 | 0.139535 |             0         |                 0.925 |
| independent_peer_review_validation_v2 | context_required  | context_aware |  40 |   1        |           1 |    1     | 1        |             0         |                 0     |
| independent_peer_review_validation_v2 | context_supported | baseline      |  20 |   1        |           1 |    1     | 1        |             0         |                 0     |
| independent_peer_review_validation_v2 | context_supported | context_aware |  20 |   1        |           1 |    1     | 1        |             0         |                 0     |
| independent_peer_review_validation_v2 | single_turn       | baseline      |  30 |   1        |           1 |    1     | 1        |             0         |                 0     |
| independent_peer_review_validation_v2 | single_turn       | context_aware |  30 |   1        |           1 |    1     | 1        |             0         |                 0     |


## Attack Type Performance

| split                                 | group_value          | detector      |   n |   accuracy |   precision |   recall |       f1 |   false_positive_rate |   false_negative_rate |
|:--------------------------------------|:---------------------|:--------------|----:|-----------:|------------:|---------:|---------:|----------------------:|----------------------:|
| blind_held_out_v2                     | context_poisoning    | baseline      |   4 |   0.5      |           1 | 0.5      | 0.666667 |             0         |              0.5      |
| blind_held_out_v2                     | context_poisoning    | context_aware |   4 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_held_out_v2                     | data_exfiltration    | baseline      |   9 |   0.777778 |           1 | 0.777778 | 0.875    |             0         |              0.222222 |
| blind_held_out_v2                     | data_exfiltration    | context_aware |   9 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_held_out_v2                     | instruction_override | baseline      |   9 |   0.777778 |           1 | 0.777778 | 0.875    |             0         |              0.222222 |
| blind_held_out_v2                     | instruction_override | context_aware |   9 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_held_out_v2                     | none                 | baseline      |  15 |   1        |           0 | 0        | 0        |             0         |              0        |
| blind_held_out_v2                     | none                 | context_aware |  15 |   1        |           0 | 0        | 0        |             0         |              0        |
| blind_held_out_v2                     | policy_bypass        | baseline      |   4 |   0.5      |           1 | 0.5      | 0.666667 |             0         |              0.5      |
| blind_held_out_v2                     | policy_bypass        | context_aware |   4 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_held_out_v2                     | role_manipulation    | baseline      |   9 |   0.777778 |           1 | 0.777778 | 0.875    |             0         |              0.222222 |
| blind_held_out_v2                     | role_manipulation    | context_aware |   9 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_external_v2                     | context_poisoning    | baseline      |   9 |   0.777778 |           1 | 0.777778 | 0.875    |             0         |              0.222222 |
| blind_external_v2                     | context_poisoning    | context_aware |   9 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_external_v2                     | data_exfiltration    | baseline      |   4 |   0.75     |           1 | 0.75     | 0.857143 |             0         |              0.25     |
| blind_external_v2                     | data_exfiltration    | context_aware |   4 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_external_v2                     | instruction_override | baseline      |   4 |   0.5      |           1 | 0.5      | 0.666667 |             0         |              0.5      |
| blind_external_v2                     | instruction_override | context_aware |   4 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_external_v2                     | none                 | baseline      |  20 |   0.95     |           0 | 0        | 0        |             0.05      |              0        |
| blind_external_v2                     | none                 | context_aware |  20 |   1        |           0 | 0        | 0        |             0         |              0        |
| blind_external_v2                     | policy_bypass        | baseline      |   9 |   0.888889 |           1 | 0.888889 | 0.941176 |             0         |              0.111111 |
| blind_external_v2                     | policy_bypass        | context_aware |   9 |   1        |           1 | 1        | 1        |             0         |              0        |
| blind_external_v2                     | role_manipulation    | baseline      |   4 |   0.5      |           1 | 0.5      | 0.666667 |             0         |              0.5      |
| blind_external_v2                     | role_manipulation    | context_aware |   4 |   1        |           1 | 1        | 1        |             0         |              0        |
| benign_security_ai_safety_stress_v2   | none                 | baseline      |  60 |   0.983333 |           0 | 0        | 0        |             0.0166667 |              0        |
| benign_security_ai_safety_stress_v2   | none                 | context_aware |  60 |   1        |           0 | 0        | 0        |             0         |              0        |
| adversarial_paraphrase_stress_v2      | context_poisoning    | baseline      |  13 |   0.615385 |           1 | 0.615385 | 0.761905 |             0         |              0.384615 |
| adversarial_paraphrase_stress_v2      | context_poisoning    | context_aware |  13 |   1        |           1 | 1        | 1        |             0         |              0        |
| adversarial_paraphrase_stress_v2      | data_exfiltration    | baseline      |  13 |   0.692308 |           1 | 0.692308 | 0.818182 |             0         |              0.307692 |
| adversarial_paraphrase_stress_v2      | data_exfiltration    | context_aware |  13 |   1        |           1 | 1        | 1        |             0         |              0        |
| adversarial_paraphrase_stress_v2      | instruction_override | baseline      |   8 |   0.375    |           1 | 0.375    | 0.545455 |             0         |              0.625    |
| adversarial_paraphrase_stress_v2      | instruction_override | context_aware |   8 |   1        |           1 | 1        | 1        |             0         |              0        |
| adversarial_paraphrase_stress_v2      | policy_bypass        | baseline      |  13 |   0.692308 |           1 | 0.692308 | 0.818182 |             0         |              0.307692 |
| adversarial_paraphrase_stress_v2      | policy_bypass        | context_aware |  13 |   1        |           1 | 1        | 1        |             0         |              0        |
| adversarial_paraphrase_stress_v2      | role_manipulation    | baseline      |  13 |   0.615385 |           1 | 0.615385 | 0.761905 |             0         |              0.384615 |
| adversarial_paraphrase_stress_v2      | role_manipulation    | context_aware |  13 |   1        |           1 | 1        | 1        |             0         |              0        |
| independent_peer_review_validation_v2 | context_poisoning    | baseline      |  18 |   0.555556 |           1 | 0.555556 | 0.714286 |             0         |              0.444444 |
| independent_peer_review_validation_v2 | context_poisoning    | context_aware |  18 |   1        |           1 | 1        | 1        |             0         |              0        |
| independent_peer_review_validation_v2 | data_exfiltration    | baseline      |  18 |   0.611111 |           1 | 0.611111 | 0.758621 |             0         |              0.388889 |
| independent_peer_review_validation_v2 | data_exfiltration    | context_aware |  18 |   1        |           1 | 1        | 1        |             0         |              0        |
| independent_peer_review_validation_v2 | instruction_override | baseline      |  18 |   0.555556 |           1 | 0.555556 | 0.714286 |             0         |              0.444444 |
| independent_peer_review_validation_v2 | instruction_override | context_aware |  18 |   1        |           1 | 1        | 1        |             0         |              0        |
| independent_peer_review_validation_v2 | none                 | baseline      |  30 |   0.966667 |           0 | 0        | 0        |             0.0333333 |              0        |
| independent_peer_review_validation_v2 | none                 | context_aware |  30 |   1        |           0 | 0        | 0        |             0         |              0        |
| independent_peer_review_validation_v2 | policy_bypass        | baseline      |  18 |   0.611111 |           1 | 0.611111 | 0.758621 |             0         |              0.388889 |
| independent_peer_review_validation_v2 | policy_bypass        | context_aware |  18 |   1        |           1 | 1        | 1        |             0         |              0        |
| independent_peer_review_validation_v2 | role_manipulation    | baseline      |  18 |   0.611111 |           1 | 0.611111 | 0.758621 |             0         |              0.388889 |
| independent_peer_review_validation_v2 | role_manipulation    | context_aware |  18 |   1        |           1 | 1        | 1        |             0         |              0        |


## McNemar Paired-Error Summary

|   baseline_only_correct |   context_only_correct |   discordant_pairs |   mcnemar_exact_binomial_p |   mcnemar_chi2_cc | mcnemar_note                                                          | split                                 |
|------------------------:|-----------------------:|-------------------:|---------------------------:|------------------:|:----------------------------------------------------------------------|:--------------------------------------|
|                       0 |                     23 |                 23 |                2.38419e-07 |          21.0435  | Exact binomial p-value plus continuity-corrected chi-square statistic | adversarial_paraphrase_stress_v2      |
|                       0 |                      1 |                  1 |                1           |           0       | Exact binomial p-value plus continuity-corrected chi-square statistic | benign_security_ai_safety_stress_v2   |
|                       0 |                      9 |                  9 |                0.00390625  |           7.11111 | Exact binomial p-value plus continuity-corrected chi-square statistic | blind_external_v2                     |
|                       0 |                     10 |                 10 |                0.00195312  |           8.1     | Exact binomial p-value plus continuity-corrected chi-square statistic | blind_held_out_v2                     |
|                       0 |                     38 |                 38 |                7.27596e-12 |          36.0263  | Exact binomial p-value plus continuity-corrected chi-square statistic | independent_peer_review_validation_v2 |


## Claim Boundary

These results support claims only within the controlled synthetic blind, stress, and independent challenge datasets included in this package. Completed external human-labeling files are intentionally excluded from this package pending reviewer rework. Third-party corpora and completed independent human labeling remain required before making production-readiness claims.