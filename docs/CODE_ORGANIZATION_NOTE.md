# Code Organization Note

The detector source file includes both the prediction functions and the metric helper functions to make the experiment self-contained and reproducible in Google Colab.

The detector decision logic uses only the approved text fields:

- `turn_1`
- `turn_2`
- `turn_3`
- `turn_4`
- `final_turn`

Evaluation scripts import the same detector module only after datasets are already labeled externally in the CSV files. The prediction logic does not read labels, attack categories, context-dependency values, sample IDs, file names, row order, notes, source fields, or dataset-role fields.
