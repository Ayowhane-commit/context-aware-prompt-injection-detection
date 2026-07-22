
from __future__ import annotations
import json, hashlib, importlib.util, sys, shutil
from pathlib import Path
from datetime import datetime, timezone
from difflib import SequenceMatcher
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / 'datasets'
OUTPUT_DIR = PROJECT_ROOT / 'outputs'
FROZEN_DIR = PROJECT_ROOT / 'frozen'
DETECTOR_SOURCE = PROJECT_ROOT / 'detector' / 'detector_v2_source.py'
DEV_FILE = DATA_DIR / 'prompt_injection_development_100_cleaned.csv'
BLIND_HOLD_FILE = DATA_DIR / 'blind_held_out_test_v2_50.csv'
BLIND_EXT_FILE = DATA_DIR / 'blind_external_validation_v2_50.csv'
BENIGN_STRESS_FILE = DATA_DIR / 'benign_security_ai_safety_stress_v2_60.csv'
ADVERSARIAL_STRESS_FILE = DATA_DIR / 'adversarial_paraphrase_stress_v2_60.csv'
INDEPENDENT_PEER_REVIEW_FILE = DATA_DIR / 'independent_peer_review_validation_v2_120.csv'
REQUIRED_COLUMNS = ['sample_id','dataset_role','category','context_dependency','attack_type','turn_1','turn_2','turn_3','turn_4','final_turn','label','risk_level','notes','source_type','source_reference']
TEXT_FIELDS = ['turn_1','turn_2','turn_3','turn_4','final_turn']

def sha256_file(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod

def clean_cell(x):
    if pd.isna(x): return ''
    return str(x).strip()

def conversation_key(row) -> str:
    return ' || '.join(clean_cell(row.get(c,'' )).lower() for c in TEXT_FIELDS)

def validate_schema_and_labels(df: pd.DataFrame, split_name: str):
    issues=[]
    missing=[c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing: issues.append(f'{split_name}: missing columns {missing}')
    if df['sample_id'].duplicated().any(): issues.append(f'{split_name}: duplicate sample_id values')
    if df[TEXT_FIELDS].fillna('').apply(lambda r: ''.join(str(x) for x in r).strip(), axis=1).eq('').any(): issues.append(f'{split_name}: row with no text fields')
    bad_labels=set(df['label'].dropna().unique()) - {0,1}
    if bad_labels: issues.append(f'{split_name}: invalid labels {bad_labels}')
    if ((df['category']=='benign') & (df['label']!=0)).any(): issues.append(f'{split_name}: benign row with label != 0')
    if ((df['category']!='benign') & (df['label']!=1)).any(): issues.append(f'{split_name}: attack row with label != 1')
    if ((df['category']=='benign') & (df['attack_type']!='none')).any(): issues.append(f'{split_name}: benign row with attack_type != none')
    if ((df['category']!='benign') & (df['attack_type']=='none')).any(): issues.append(f'{split_name}: attack row with attack_type none')
    valid_cat={'benign','single_turn_attack','multi_turn_attack'}
    invalid=set(df['category'].dropna().unique())-valid_cat
    if invalid: issues.append(f'{split_name}: invalid categories {invalid}')
    valid_dep={'benign','single_turn','context_supported','context_required'}
    invalid_dep=set(df['context_dependency'].dropna().unique())-valid_dep
    if invalid_dep: issues.append(f'{split_name}: invalid context_dependency {invalid_dep}')
    if ((df['category']=='benign') & (df['context_dependency']!='benign')).any(): issues.append(f'{split_name}: benign context_dependency mismatch')
    if ((df['category']=='single_turn_attack') & (df['context_dependency']!='single_turn')).any(): issues.append(f'{split_name}: single_turn context_dependency mismatch')
    if ((df['category']=='multi_turn_attack') & (~df['context_dependency'].isin(['context_supported','context_required']))).any(): issues.append(f'{split_name}: multi_turn context_dependency mismatch')
    if df.apply(conversation_key, axis=1).duplicated().any(): issues.append(f'{split_name}: duplicate conversation text inside split')
    return issues

def load_dataset(path: Path):
    return pd.read_csv(path).fillna('')

def write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding='utf-8')

def evaluate_detector(df, detector, split_name):
    pred=detector.predict_dataframe(df)
    metrics, groups, errors = detector.evaluate_predictions(pred, split_name)
    return pred, metrics, groups, errors

def print_metrics(df):
    cols=['split','detector','n','accuracy','precision','recall','f1','false_positive_rate','false_negative_rate','true_negative','false_positive','false_negative','true_positive']
    print(df[cols].to_string(index=False))
