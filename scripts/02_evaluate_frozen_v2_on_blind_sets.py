
from __future__ import annotations
import json
import pandas as pd
from common_utils_v2 import (
    BLIND_HOLD_FILE, BLIND_EXT_FILE, BENIGN_STRESS_FILE, ADVERSARIAL_STRESS_FILE, INDEPENDENT_PEER_REVIEW_FILE,
    FROZEN_DIR, OUTPUT_DIR, load_dataset, load_module, evaluate_detector, print_metrics,
    sha256_file, validate_schema_and_labels, write_json, utc_now, PROJECT_ROOT
)

FINAL_SETS = [
    ('blind_held_out_v2', BLIND_HOLD_FILE),
    ('blind_external_v2', BLIND_EXT_FILE),
    ('benign_security_ai_safety_stress_v2', BENIGN_STRESS_FILE),
    ('adversarial_paraphrase_stress_v2', ADVERSARIAL_STRESS_FILE),
    ('independent_peer_review_validation_v2', INDEPENDENT_PEER_REVIEW_FILE),
]

def main():
    out=OUTPUT_DIR/'02_v2_blind_validation'; out.mkdir(parents=True, exist_ok=True)
    manifest_path=FROZEN_DIR/'freeze_manifest_v2.json'
    frozen_path=FROZEN_DIR/'frozen_detector_v2.py'
    if not manifest_path.exists() or not frozen_path.exists():
        print('Frozen V2 detector not found. Run scripts/01_run_diagnostic_and_freeze_v2.py first.')
        return 1
    manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
    current_hash=sha256_file(frozen_path)
    if current_hash != manifest['frozen_detector_sha256']:
        print('ERROR: Frozen detector hash mismatch. The detector was edited after freeze.')
        print('Expected:', manifest['frozen_detector_sha256'])
        print('Current :', current_hash)
        return 1
    detector=load_module(frozen_path, 'frozen_detector_v2_runtime')
    all_metrics=[]; all_groups=[]; all_errors=[]; dataset_hashes=[]
    for split,path in FINAL_SETS:
        df=load_dataset(path)
        issues=validate_schema_and_labels(df, split)
        if issues:
            print('Validation issues in', split, issues); return 1
        pred, metrics, groups, errors=evaluate_detector(df, detector, split)
        pred.to_csv(out/f'{split}_predictions_frozen_v2.csv', index=False)
        metrics.to_csv(out/f'{split}_metrics_frozen_v2.csv', index=False)
        groups.to_csv(out/f'{split}_group_metrics_frozen_v2.csv', index=False)
        errors.to_csv(out/f'{split}_errors_frozen_v2.csv', index=False)
        all_metrics.append(metrics); all_groups.append(groups); all_errors.append(errors)
        dataset_hashes.append({'split':split,'file':str(path.relative_to(PROJECT_ROOT)),'sha256':sha256_file(path),'rows':len(df)})
    metrics_all=pd.concat(all_metrics, ignore_index=True)
    groups_all=pd.concat(all_groups, ignore_index=True)
    errors_all=pd.concat(all_errors, ignore_index=True) if any(len(e)>0 for e in all_errors) else pd.DataFrame()
    metrics_all.to_csv(out/'blind_validation_metrics_all_v2.csv', index=False)
    groups_all.to_csv(out/'blind_validation_group_metrics_all_v2.csv', index=False)
    errors_all.to_csv(out/'blind_validation_errors_all_v2.csv', index=False)
    pd.DataFrame(dataset_hashes).to_csv(out/'blind_validation_dataset_hashes_v2.csv', index=False)
    write_json(out/'blind_validation_manifest_v2.json', {
        'evaluation_time_utc':utc_now(),
        'frozen_detector_sha256_verified':current_hash,
        'evaluated_sets':[x[0] for x in FINAL_SETS],
        'dataset_hashes':dataset_hashes,
        'important_note':'Final claims must be based only on frozen-detector results on fresh blind and stress sets.'
    })
    print('\nBLIND/STRESS VALIDATION V2 METRICS:')
    print_metrics(metrics_all)
    print(f'Errors written: {len(errors_all)} rows')
    return 0
if __name__=='__main__':
    raise SystemExit(main())
