# Runtime packet ML development

The runtime contract remains schema 1.0: the exact ordered 23 float features in
`ai.feature_extractor.FEATURE_NAMES`. Missing packet fields use the extractor's
existing zero semantics. Units, rolling timestamp windows, lifetime byte counts,
bounded endpoint diversity and FlowTracker caps are unchanged; see
[AI architecture](ai_architecture.md). UNSW's 42 flow predictors remain separate.

The V3 AI Intelligence workspace displays retained scored and unscored packet counts, model name/version and feature schema when available, recent suspicious model outputs, and a separate table of bounded behavioral heuristic observations. Queue saturation marks a packet unscored with an explicit reason. Without a trusted compatible model, deterministic packet interpretation and heuristic analysis continue; no prediction is synthesized.

## Prepare labeled data

Use authorized captures and defensible external annotations. Example manifest
(paths relative to the manifest):

```json
{
  "provenance": "Describe authorization, collection environment and labeling experiment",
  "captures": [
    {"path": "session.pcap", "capture_id": "session-1", "group_id": "experiment-1",
     "packet_labels": {"1": "BENIGN", "2": "SUSPICIOUS"}}
  ]
}
```

Supply a 1-based label for every packet, or an explicit capture-wide `label`
when the experiment justifies it. Labels are never inferred from volume or
filenames. Existing binary label normalization maps annotated malicious/high-risk
categories to SUSPICIOUS; this is a binary prediction, not an attack verdict.
Related sessions/scenarios must share `group_id`, including repeated experiments.
Choosing independent groups remains the dataset curator's responsibility.

```powershell
python -m training.runtime_dataset manifest.json runtime.csv
python -m training.runtime_pipeline runtime.csv --output-dir local-model --family logistic
python -m training.runtime_pipeline runtime.csv --output-dir local-model --evaluate
```

Preparation uses the runtime parser, fresh default FlowTracker per capture and
the same feature extractor. Preserve recorded packet order; reject decreasing
or nonfinite timestamps. Reject missing labels, malformed features and empty
captures. CSV adds grouping/capture identifiers and packet SHA-256 after the
feature/label columns. A metadata sidecar records capture hashes/counts, schema,
provenance, CSV hash and feature min/max summaries. Default/maximum 200,000 rows,
1,000 captures, 1 MiB manifest and 2 MiB dataset metadata. Existing outputs are
refused; cancellation removes only outputs created by that preparation run.
Capture files are assumed stable while read. No packet payload is copied into
the feature CSV; metadata and traffic features can still be sensitive.

## Train and evaluate

GroupShuffleSplit uses seed 42 and a 25% group holdout by default. Related capture
groups never cross the split. Identical serialized packet hashes crossing the
split cause rejection; the curator must regroup related data. Each split must
contain both classes. Fit scaling and classifier only on training rows.
Candidate families are `logistic`, `forest`, and `histogram`; CPU parallelism is
bounded for RandomForest. The family is an explicit experiment setting, not an
automatically selected winner. Comparing families on this holdout uses it for
model selection; reserve another independent test set before making final
performance claims. No hyperparameter search is performed on test packets.

Metadata records source hashes/provenance, split groups/counts, family and
parameters, seed, schema, Python/NumPy/sklearn versions and evaluation. The saved
joblib file has a SHA-256 checked before deserialization. Legacy trusted schema
1.0 artifacts without a hash remain compatible. Hashes detect accidental
replacement, not an attacker who controls both artifact and metadata. Models
remain trusted local executable artifacts; they are never downloaded by this
pipeline. Explicit `--force` is required to replace the runtime artifact pair;
UNSW research destinations remain prohibited.

Evaluation reloads through ModelLoader, checks the original dataset hash and
recorded disjoint groups, and predicts only held-out rows without fitting.
Metrics include per-class precision/recall/F1/support, confusion matrix, class
counts, FPR/FNR, ROC-AUC, average precision, Brier score, calibration-bin summaries,
batch inference time and artifact size. Timing excludes feature extraction,
queues and GUI rendering. A single grouped split does not establish confidence
intervals or cross-environment generalization. Probabilities are uncalibrated
unless independently validated; calibration bins describe measured agreement.

Forest importance and scaled linear coefficients are explicitly global/model
descriptors, not causal explanations for an individual packet. Unsupported
models receive no fabricated explanation. Runtime ModelLoader checks 23 finite
values, class membership and probability validity; confidence aligns with the
predicted class, rather than assuming it is always the maximum probability.

The older `training.train` and `training.evaluate` CSV commands remain available
for compatibility, with stricter validation. They have no group provenance and
must not be used to claim leakage-resistant evaluation. Use the new workflow
for documented runtime experiments. Training cancellation is checked around
preparation, fitting and evaluation; a sklearn fit cannot be interrupted mid-call.

## Current evidence

No suitable labeled runtime dataset was supplied. No production runtime model
is bundled, and no real-world detection metrics have been measured. Automated
tests train small synthetic fixtures only to verify reproducibility,
serialization, grouped splitting, no-refit evaluation, error handling,
cancellation and schema compatibility. These test numbers are not detection
performance evidence. Python 3.11 CI passed for feature commit `28cc880`;
later commits require their own checks.
