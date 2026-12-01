"""Reproducible grouped runtime training and held-out evaluation.

python -m training.runtime_pipeline DATASET.csv --output-dir PATH --family logistic
"""
import argparse
from collections import Counter
import json
import platform
import time
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, average_precision_score, brier_score_loss
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ai.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ai.model_loader import ModelLoader
from training.runtime_dataset import load_grouped_dataset, _check_cancel
from training.train import _resolve_output_paths, _ensure_output_available, _stage_and_save


def grouped_split(rows, seed=42, test_size=0.25):
    if not 0 < test_size < 1:
        raise ValueError('test_size must be between zero and one')
    groups = [row['group'] for row in rows]
    if len(set(groups)) < 2:
        raise ValueError('At least two independent session/scenario groups required')
    train, test = next(GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed).split(rows, groups=groups))
    train_hashes = {rows[i]['packet_sha256'] for i in train}
    test_hashes = {rows[i]['packet_sha256'] for i in test}
    if train_hashes & test_hashes:
        raise ValueError('Identical packet leakage across groups; regroup related captures')
    if len({rows[i]['label'] for i in train}) < 2 or len({rows[i]['label'] for i in test}) < 2:
        raise ValueError('Both splits need both classes; supply more independent labeled groups')
    return train, test


def build_pipeline(family, seed):
    if family == 'logistic':
        classifier = LogisticRegression(random_state=seed, class_weight='balanced', max_iter=1000)
    elif family == 'forest':
        classifier = RandomForestClassifier(n_estimators=100, max_depth=16, random_state=seed,
                                            class_weight='balanced', n_jobs=1)
    elif family == 'histogram':
        classifier = HistGradientBoostingClassifier(random_state=seed, max_iter=100, max_leaf_nodes=15)
    else:
        raise ValueError('Unsupported runtime model family')
    return Pipeline([('scale', StandardScaler()), ('classifier', classifier)])


def measure(model, features, labels):
    began = time.perf_counter()
    predictions = model.predict(features)
    elapsed = time.perf_counter() - began
    classes = [str(c) for c in model.classes_]
    matrix = confusion_matrix(labels, predictions, labels=classes)
    report = dict(classification=classification_report(labels, predictions, labels=classes,
        output_dict=True, zero_division=0), classes=classes, confusion_matrix=matrix.tolist(),
        class_support=dict(Counter(labels)), prediction_seconds=elapsed,
        batch_seconds_per_packet=elapsed / len(features),
        latency_scope='Batch prediction only; excludes capture, feature extraction, GUI and queueing')
    if len(classes) == 2 and 'SUSPICIOUS' in classes:
        positive = classes.index('SUSPICIOUS')
        negative = 1 - positive
        tp, fn = int(matrix[positive, positive]), int(matrix[positive, negative])
        fp, tn = int(matrix[negative, positive]), int(matrix[negative, negative])
        report.update(false_positive_rate=fp/(fp+tn) if fp+tn else None,
                      false_negative_rate=fn/(fn+tp) if fn+tp else None)
        if callable(getattr(model, 'predict_proba', None)):
            probabilities = model.predict_proba(features)[:, positive]
            truth = np.asarray(labels) == 'SUSPICIOUS'
            if len(set(truth)) == 2:
                bins = []
                for lo in np.arange(0, 1, .1):
                    selected = (probabilities >= lo) & (probabilities < lo+.1 if lo < .9 else probabilities <= 1)
                    if selected.any():
                        bins.append(dict(count=int(selected.sum()), mean_probability=float(probabilities[selected].mean()),
                                         observed_fraction=float(truth[selected].mean())))
                report.update(roc_auc=float(roc_auc_score(truth, probabilities)),
                    pr_auc_average_precision=float(average_precision_score(truth, probabilities)),
                    brier_score=float(brier_score_loss(truth, probabilities)), calibration_bins=bins)
    report['uncertainty'] = 'Single grouped holdout; correlated packets reduce effective sample size. No calibrated attack-probability claim.'
    classifier = model.named_steps.get('classifier')
    if hasattr(classifier, 'feature_importances_'):
        report['global_feature_importance'] = dict(zip(FEATURE_NAMES, map(float, classifier.feature_importances_)))
        report['importance_scope'] = 'Global fitted-model importance; not individual causality.'
    elif hasattr(classifier, 'coef_'):
        report['scaled_feature_coefficients'] = dict(zip(FEATURE_NAMES, map(float, classifier.coef_[0])))
        report['importance_scope'] = 'Linear coefficients after scaling; not a causal explanation.'
    return report


def train_runtime(dataset, output_dir, family='logistic', seed=42, test_size=.25, force=False, cancel_event=None):
    output_dir, model_path, metadata_path = _resolve_output_paths(output_dir)
    _ensure_output_available(model_path, metadata_path, force)
    rows, provenance = load_grouped_dataset(dataset)
    train, test = grouped_split(rows, seed, test_size)
    _check_cancel(cancel_event)
    model = build_pipeline(family, seed)
    model.fit([rows[i]['features'] for i in train], [rows[i]['label'] for i in train])
    _check_cancel(cancel_event)
    metrics = measure(model, [rows[i]['features'] for i in test], [rows[i]['label'] for i in test])
    metadata = dict(model_name='runtime-' + family, model_version='2.0',
        feature_schema_version=FEATURE_SCHEMA_VERSION, features=list(FEATURE_NAMES),
        classes=[str(c) for c in model.classes_], family=family, random_seed=seed,
        split=dict(method='GroupShuffleSplit', test_size=test_size,
            train_groups=sorted({rows[i]['group'] for i in train}),
            test_groups=sorted({rows[i]['group'] for i in test})),
        dataset_sha256=provenance['sha256'], dataset_provenance=provenance['provenance'],
        sources=provenance['sources'], training_rows=len(train), test_rows=len(test),
        python_version=platform.python_version(), sklearn_version=sklearn.__version__,
        numpy_version=np.__version__, evaluation=metrics,
        training_configuration=model.get_params(deep=False).__class__.__name__)
    metadata['training_configuration'] = {k: v for k,v in model.named_steps['classifier'].get_params().items()
                                          if isinstance(v, (str,int,float,bool,type(None)))}
    _check_cancel(cancel_event)
    _stage_and_save(model, metadata, output_dir, model_path, metadata_path, force)
    return metadata


def evaluate_runtime(dataset, model_dir):
    rows, provenance = load_grouped_dataset(dataset)
    model_dir = Path(model_dir)
    loader = ModelLoader(model_dir/'threat_model.joblib', model_dir/'metadata.json')
    if not loader.available:
        raise ValueError(loader.error)
    metadata = loader.metadata
    if metadata.get('dataset_sha256') != provenance['sha256']:
        raise ValueError('Evaluation dataset does not match recorded grouped split')
    train_groups = set(metadata['split']['train_groups'])
    test_groups = set(metadata['split']['test_groups'])
    if train_groups & test_groups:
        raise ValueError('Training/evaluation group leakage')
    heldout = [row for row in rows if row['group'] in test_groups]
    if not heldout:
        raise ValueError('No recorded held-out rows')
    report = measure(loader.model, [r['features'] for r in heldout], [r['label'] for r in heldout])
    report['artifact_bytes'] = loader.model_path.stat().st_size
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--family', choices=['logistic','forest','histogram'], default='logistic')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--test-size', type=float, default=.25)
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--evaluate', action='store_true')
    args = parser.parse_args()
    result = evaluate_runtime(args.dataset, args.output_dir) if args.evaluate else train_runtime(
        args.dataset, args.output_dir, args.family, args.seed, args.test_size, args.force)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
