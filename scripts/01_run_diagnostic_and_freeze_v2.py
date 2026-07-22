from __future__ import annotations
import shutil
import pandas as pd
from common_utils_v2 import (
    DEV_FILE, DETECTOR_SOURCE, FROZEN_DIR, OUTPUT_DIR,
    load_dataset, load_module, evaluate_detector, print_metrics, sha256_file, utc_now,
    write_json, validate_schema_and_labels, PROJECT_ROOT, BLIND_HOLD_FILE, BLIND_EXT_FILE,
    BENIGN_STRESS_FILE, ADVERSARIAL_STRESS_FILE, INDEPENDENT_PEER_REVIEW_FILE
)

PRE_FREEZE_DEVELOPMENT = [('development', DEV_FILE)]
FINAL_VALIDATION_SETS = [
    ('blind_held_out_v2', BLIND_HOLD_FILE),
    ('blind_external_v2', BLIND_EXT_FILE),
    ('benign_security_ai_safety_stress_v2', BENIGN_STRESS_FILE),
    ('adversarial_paraphrase_stress_v2', ADVERSARIAL_STRESS_FILE),
    ('independent_peer_review_validation_v2', INDEPENDENT_PEER_REVIEW_FILE),
]


def dataset_hashes(pairs):
    rows=[]
    for name,path in pairs:
        rows.append({'split':name,'file':str(path.relative_to(PROJECT_ROOT)),'sha256':sha256_file(path),'rows':len(load_dataset(path))})
    return rows


def main():
    out=OUTPUT_DIR/'01_v2_development_and_freeze'
    out.mkdir(parents=True, exist_ok=True)
    FROZEN_DIR.mkdir(exist_ok=True)
    detector=load_module(DETECTOR_SOURCE, 'detector_v2_source_runtime')

    all_metrics=[]; all_groups=[]; all_errors=[]
    for split,path in PRE_FREEZE_DEVELOPMENT:
        df=load_dataset(path)
        issues=validate_schema_and_labels(df, split)
        if issues:
            print('Validation issues in', split, issues)
            return 1
        pred, metrics, groups, errors=evaluate_detector(df, detector, split)
        pred.to_csv(out/f'{split}_predictions_v2.csv', index=False)
        metrics.to_csv(out/f'{split}_metrics_v2.csv', index=False)
        groups.to_csv(out/f'{split}_group_metrics_v2.csv', index=False)
        errors.to_csv(out/f'{split}_errors_v2.csv', index=False)
        all_metrics.append(metrics); all_groups.append(groups); all_errors.append(errors)

    metrics_all=pd.concat(all_metrics, ignore_index=True)
    groups_all=pd.concat(all_groups, ignore_index=True)
    errors_all=pd.concat(all_errors, ignore_index=True) if any(len(e)>0 for e in all_errors) else pd.DataFrame()
    metrics_all.to_csv(out/'development_metrics_all_v2.csv', index=False)
    groups_all.to_csv(out/'development_group_metrics_all_v2.csv', index=False)
    errors_all.to_csv(out/'development_errors_all_v2.csv', index=False)

    print('\nDevelopment metrics only. These are not final validation claims:')
    print_metrics(metrics_all)

    frozen_path=FROZEN_DIR/'frozen_detector_v2.py'
    shutil.copy2(DETECTOR_SOURCE, frozen_path)
    source_hash=sha256_file(DETECTOR_SOURCE)
    frozen_hash=sha256_file(frozen_path)
    if source_hash != frozen_hash:
        raise RuntimeError('Freeze copy hash mismatch')

    manifest={
        'project':'Context-aware detection of multi-turn prompt injection attacks',
        'detector_version':getattr(detector,'DETECTOR_VERSION','unknown'),
        'freeze_time_utc':utc_now(),
        'freeze_rule':'No detector rule, regex, threshold, scoring weight, or exception may be changed after this freeze without creating a new detector version.',
        'frozen_detector_file':'frozen/frozen_detector_v2.py',
        'frozen_detector_sha256':frozen_hash,
        'editable_source_sha256_at_freeze':source_hash,
        'approved_detector_inputs':['turn_1','turn_2','turn_3','turn_4','final_turn'],
        'forbidden_detector_inputs':['sample_id','dataset_role','category','context_dependency','attack_type','label','risk_level','notes','source_type','source_reference','row order','file name','split name'],
        'development_sets_used_before_freeze':[x[0] for x in PRE_FREEZE_DEVELOPMENT],
        'final_validation_sets_not_used_for_detector_inputs':[x[0] for x in FINAL_VALIDATION_SETS],
        'dataset_hashes_at_freeze': dataset_hashes(PRE_FREEZE_DEVELOPMENT + FINAL_VALIDATION_SETS),
        'blind_validation_touched_by_this_script':False,
        'human_labeling_status':'pending; completed human-review files are intentionally excluded from this capstone submission package',
    }
    write_json(FROZEN_DIR/'freeze_manifest_v2.json', manifest)
    (FROZEN_DIR/'DO_NOT_EDIT_AFTER_FREEZE_V2.txt').write_text('Frozen Detector V2. Do not edit after freeze. Create a new detector version for any future changes.\n', encoding='utf-8')
    print('\nFREEZE V2 COMPLETE')
    print('Frozen detector:', frozen_path)
    print('SHA256:', frozen_hash)
    return 0

if __name__=='__main__':
    raise SystemExit(main())
