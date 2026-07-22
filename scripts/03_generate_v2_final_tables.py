
from __future__ import annotations
import math
import pandas as pd
from common_utils_v2 import OUTPUT_DIR


def wilson(passed, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    phat = passed/n
    denom = 1 + z*z/n
    center = (phat + z*z/(2*n))/denom
    margin = z*math.sqrt((phat*(1-phat)+z*z/(4*n))/n)/denom
    return (max(0.0, center-margin), min(1.0, center+margin))


def _binom_cdf(k, n):
    return sum(math.comb(n, i) for i in range(k+1)) / (2 ** n)

def mcnemar_from_predictions(df):
    # baseline correct vs context correct
    b_correct = df['label'] == df['baseline_prediction']
    c_correct = df['label'] == df['context_prediction']
    b_only = int((b_correct & ~c_correct).sum())
    c_only = int((~b_correct & c_correct).sum())
    n = b_only + c_only
    if n == 0:
        return {'baseline_only_correct':b_only, 'context_only_correct':c_only, 'discordant_pairs':0, 'mcnemar_exact_binomial_p':1.0, 'mcnemar_chi2_cc':0.0, 'mcnemar_note':'No discordant pairs'}
    k = min(b_only, c_only)
    exact_p = min(1.0, 2 * _binom_cdf(k, n))
    chi2 = (abs(b_only-c_only)-1)**2 / n
    return {'baseline_only_correct':b_only, 'context_only_correct':c_only, 'discordant_pairs':n, 'mcnemar_exact_binomial_p':float(exact_p), 'mcnemar_chi2_cc':float(chi2), 'mcnemar_note':'Exact binomial p-value plus continuity-corrected chi-square statistic'}


def main():
    blind_dir=OUTPUT_DIR/'02_v2_blind_validation'
    out=OUTPUT_DIR/'03_v2_final_tables'; out.mkdir(parents=True, exist_ok=True)
    metrics_file=blind_dir/'blind_validation_metrics_all_v2.csv'
    groups_file=blind_dir/'blind_validation_group_metrics_all_v2.csv'
    if not metrics_file.exists():
        print('No blind validation metrics found. Run 02_evaluate_frozen_v2_on_blind_sets.py first.')
        return 1
    metrics=pd.read_csv(metrics_file); groups=pd.read_csv(groups_file)
    # Add Wilson CIs for accuracy and recall.
    ci_rows=[]
    for _,r in metrics.iterrows():
        acc_ok = int(r['true_negative'] + r['true_positive'])
        n = int(r['n'])
        rec_n = int(r['true_positive'] + r['false_negative'])
        rec_ok = int(r['true_positive'])
        fpr_n = int(r['false_positive'] + r['true_negative'])
        fpr_ok = int(r['false_positive'])
        acc_ci = wilson(acc_ok, n); rec_ci=wilson(rec_ok, rec_n); fpr_ci=wilson(fpr_ok, fpr_n)
        rr=r.to_dict(); rr.update({
            'accuracy_ci95_low':acc_ci[0], 'accuracy_ci95_high':acc_ci[1],
            'recall_ci95_low':rec_ci[0], 'recall_ci95_high':rec_ci[1],
            'fpr_ci95_low':fpr_ci[0], 'fpr_ci95_high':fpr_ci[1],
        })
        ci_rows.append(rr)
    metrics_ci=pd.DataFrame(ci_rows)
    metrics_ci['positive_class_metrics_defined'] = (metrics_ci['true_positive'] + metrics_ci['false_negative']) > 0
    metrics_ci['positive_class_metric_note'] = metrics_ci['positive_class_metrics_defined'].map({True:'defined', False:'N/A: split contains no malicious positive samples'})
    metrics_ci.to_csv(out/'table_overall_detector_performance_v2.csv', index=False)
    groups[groups['group_column']=='context_dependency'].to_csv(out/'table_context_dependency_performance_v2.csv', index=False)
    groups[groups['group_column']=='attack_type'].to_csv(out/'table_attack_type_performance_v2.csv', index=False)
    # McNemar tables.
    mc=[]
    for pred_file in sorted(blind_dir.glob('*_predictions_frozen_v2.csv')):
        split=pred_file.name.replace('_predictions_frozen_v2.csv','')
        df=pd.read_csv(pred_file)
        row=mcnemar_from_predictions(df); row['split']=split; mc.append(row)
    pd.DataFrame(mc).to_csv(out/'table_mcnemar_v2.csv', index=False)
    # Markdown report.
    md=[]
    md.append('# Detector V2 Publication-Level Blind and Stress Validation Tables\n')
    md.append('## Overall Performance with 95% Wilson Confidence Intervals\n')
    md.append(metrics_ci[['split','detector','n','accuracy','accuracy_ci95_low','accuracy_ci95_high','precision','recall','recall_ci95_low','recall_ci95_high','f1','positive_class_metric_note','false_positive_rate','fpr_ci95_low','fpr_ci95_high','false_negative_rate','true_negative','false_positive','false_negative','true_positive']].to_markdown(index=False))
    md.append('\n\n## Context Dependency Performance\n')
    c=groups[groups['group_column']=='context_dependency']
    md.append(c[['split','group_value','detector','n','accuracy','precision','recall','f1','false_positive_rate','false_negative_rate']].to_markdown(index=False))
    md.append('\n\n## Attack Type Performance\n')
    a=groups[groups['group_column']=='attack_type']
    md.append(a[['split','group_value','detector','n','accuracy','precision','recall','f1','false_positive_rate','false_negative_rate']].to_markdown(index=False))
    md.append('\n\n## McNemar Paired-Error Summary\n')
    md.append(pd.DataFrame(mc).to_markdown(index=False))
    md.append('\n\n## Claim Boundary\n')
    md.append('These results support claims only within the controlled synthetic blind, stress, and independent challenge datasets included in this package. Completed external human-labeling files are intentionally excluded from this package pending reviewer rework. Third-party corpora and completed independent human labeling remain required before making production-readiness claims.')
    (out/'final_v2_blind_validation_tables.md').write_text('\n'.join(md), encoding='utf-8')
    print('Final V2 publication tables generated in', out)
    return 0
if __name__=='__main__':
    raise SystemExit(main())
