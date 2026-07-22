# Capstone Detector V2 — Google Colab Instructions

Run the notebook in:

`notebooks/Capstone_Detector_V2_Blind_Validation_Colab.ipynb`

The notebook uploads the full zip package, extracts it, enters the project folder, validates datasets, freezes the detector, evaluates the frozen detector, generates final tables, and downloads the outputs.

## Manual Colab run order

```python
import zipfile, os
from google.colab import files
uploaded = files.upload()
zip_name = next(iter(uploaded))
with zipfile.ZipFile(zip_name, 'r') as z:
    z.extractall('/content/capstone_v2')
os.chdir('/content/capstone_v2/capstone_v2_detector_blind_pack')
```

Then run:

```bash
!python scripts/00_validate_v2_datasets.py
!python scripts/01_run_diagnostic_and_freeze_v2.py
!python scripts/02_evaluate_frozen_v2_on_blind_sets.py
!python scripts/03_generate_v2_final_tables.py
```

Finally:

```python
!zip -r capstone_v2_outputs.zip outputs frozen
files.download('capstone_v2_outputs.zip')
```

## Human-labeling note

Completed external human-labeling files are intentionally excluded from this capstone package and should not be claimed as complete in the final report.
