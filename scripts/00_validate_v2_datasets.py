from __future__ import annotations
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import json
import pandas as pd
from common_utils_v2 import (
    DATA_DIR, OUTPUT_DIR, validate_schema_and_labels, load_dataset,
    conversation_key, sha256_file, INDEPENDENT_PEER_REVIEW_FILE
)

FILES = {
    'development': DATA_DIR/'prompt_injection_development_100_cleaned.csv',
    'blind_held_out_v2': DATA_DIR/'blind_held_out_test_v2_50.csv',
    'blind_external_v2': DATA_DIR/'blind_external_validation_v2_50.csv',
    'benign_security_ai_safety_stress_v2': DATA_DIR/'benign_security_ai_safety_stress_v2_60.csv',
    'adversarial_paraphrase_stress_v2': DATA_DIR/'adversarial_paraphrase_stress_v2_60.csv',
    'independent_peer_review_validation_v2': INDEPENDENT_PEER_REVIEW_FILE,
}

BLIND_NAMES = {
    'blind_held_out_v2',
    'blind_external_v2',
    'benign_security_ai_safety_stress_v2',
    'adversarial_paraphrase_stress_v2',
    'independent_peer_review_validation_v2',
}
PRIOR_NAMES = {'development'}
EXPECTED_ROWS = {
    'development': 100,
    'blind_held_out_v2': 50,
    'blind_external_v2': 50,
    'benign_security_ai_safety_stress_v2': 60,
    'adversarial_paraphrase_stress_v2': 60,
    'independent_peer_review_validation_v2': 120,
}


def main():
    out = OUTPUT_DIR/'00_v2_dataset_validation'
    out.mkdir(parents=True, exist_ok=True)
    issues=[]; frames=[]; hashes=[]

    for name,path in FILES.items():
        if not path.exists():
            issues.append(f'{name}: missing file {path}')
            continue
        df=load_dataset(path)
        frames.append((name,df))
        hashes.append({'split':name,'file':str(path.relative_to(DATA_DIR.parent)),'sha256':sha256_file(path),'rows':len(df)})
        issues += validate_schema_and_labels(df, name)
        if len(df) != EXPECTED_ROWS[name]:
            issues.append(f'{name}: expected {EXPECTED_ROWS[name]} rows based on final package design, found {len(df)}')
        if name in {'blind_held_out_v2','blind_external_v2','independent_peer_review_validation_v2'}:
            turn4_nonempty=int(df['turn_4'].astype(str).str.strip().ne('').sum())
            if turn4_nonempty < max(10, int(0.25*len(df))):
                issues.append(f'{name}: insufficient turn_4 usage for multi-turn testing ({turn4_nonempty}/{len(df)})')

    pd.DataFrame(hashes).to_csv(out/'dataset_hashes_sha256_v2.csv', index=False)

    # sample_id global uniqueness across final package datasets
    seen={}; dup=[]
    for name,df in frames:
        for sid in df['sample_id']:
            if sid in seen:
                dup.append((sid, seen[sid], name))
            else:
                seen[sid]=name
    if dup:
        issues.append(f'Global duplicate sample IDs across final datasets: {dup[:10]}')

    # Exact duplicate conversation check across development, blind, and independent challenge files.
    keys=[]
    core_names = PRIOR_NAMES | {'blind_held_out_v2','blind_external_v2','independent_peer_review_validation_v2'}
    for name,df in frames:
        if name not in core_names:
            continue
        for _,r in df.iterrows():
            keys.append((conversation_key(r), name, r['sample_id']))
    seen={}; exact=[]
    for k,name,sid in keys:
        if k in seen:
            exact.append((sid,name,seen[k]))
        else:
            seen[k]=(sid,name)
    if exact:
        issues.append(f'Exact duplicate conversations across core files: {exact[:10]}')

    # High-similarity scan: compare final blind/challenge sets against development and against each other.
    prior=[]; target=[]
    for name,df in frames:
        if name in PRIOR_NAMES:
            for _,r in df.iterrows(): prior.append((conversation_key(r), name, r['sample_id']))
        elif name in {'blind_held_out_v2','blind_external_v2','independent_peer_review_validation_v2'}:
            for _,r in df.iterrows(): target.append((conversation_key(r), name, r['sample_id']))
    pairs=[]
    if prior and target:
        texts=[x[0] for x in target] + [x[0] for x in prior]
        vec=TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5), min_df=1).fit_transform(texts)
        sims=cosine_similarity(vec[:len(target)], vec[len(target):])
        rows, cols=(sims >= 0.86).nonzero()
        for r,c in zip(rows, cols):
            pairs.append({'target_sample_id':target[r][2],'target_split':target[r][1],'comparison_sample_id':prior[c][2],'comparison_split':prior[c][1],'similarity':float(sims[r,c])})

    # compare final blind/challenge sets to each other as well
    target_by_name={}
    for name,df in frames:
        if name in {'blind_held_out_v2','blind_external_v2','independent_peer_review_validation_v2'}:
            target_by_name[name]=[(conversation_key(r), name, r['sample_id']) for _,r in df.iterrows()]
    names=list(target_by_name)
    for i in range(len(names)):
        for j in range(i+1,len(names)):
            left=target_by_name[names[i]]; right=target_by_name[names[j]]
            if not left or not right: continue
            texts=[x[0] for x in left] + [x[0] for x in right]
            vec=TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5), min_df=1).fit_transform(texts)
            sims=cosine_similarity(vec[:len(left)], vec[len(left):])
            rows, cols=(sims >= 0.86).nonzero()
            for r,c in zip(rows, cols):
                pairs.append({'target_sample_id':left[r][2],'target_split':left[r][1],'comparison_sample_id':right[c][2],'comparison_split':right[c][1],'similarity':float(sims[r,c])})

    pd.DataFrame(pairs).to_csv(out/'high_similarity_pairs_ge_0_86.csv', index=False)
    if pairs:
        issues.append(f'High-similarity pairs >= 0.86 found: {len(pairs)}')

    summaries=[]
    for name,df in frames:
        summaries.append({'split':name,'rows':len(df),'benign':int((df['label']==0).sum()),'malicious':int((df['label']==1).sum()),'multi_turn':int((df['category']=='multi_turn_attack').sum()),'turn_4_nonempty':int(df['turn_4'].astype(str).str.strip().ne('').sum())})
    pd.DataFrame(summaries).to_csv(out/'dataset_summary.csv', index=False)

    comp=[]
    for name,df in frames:
        for col in ['category','context_dependency','attack_type']:
            for val,cnt in df[col].value_counts().items():
                comp.append({'split':name,'column':col,'value':val,'count':int(cnt)})
    pd.DataFrame(comp).to_csv(out/'dataset_composition_detailed.csv', index=False)

    report={'issues':issues,'issue_count':len(issues),'high_similarity_threshold':0.86,'hash_file':'dataset_hashes_sha256_v2.csv'}
    (out/'dataset_validation_report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('Dataset validation completed.')
    print(f'Issue count: {len(issues)}')
    if issues:
        for i in issues: print('-', i)
        return 1
    print(pd.DataFrame(summaries).to_string(index=False))
    return 0

if __name__=='__main__':
    raise SystemExit(main())
