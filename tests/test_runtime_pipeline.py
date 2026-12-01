"""Synthetic infrastructure checks; these are not detector performance evidence."""
import csv
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import numpy as np
from scapy.all import wrpcap

from ai.feature_extractor import FEATURE_NAMES, extract_features
from ai.flow_tracker import FlowTracker
from ai.model_loader import ModelLoader
from ai.detector import ThreatDetector
from core.parser import get_packet_metadata
from tests.test_reassembly import packet
from tests.test_model_loader import CompatibleModel
from training.runtime_dataset import build_dataset, load_grouped_dataset, sha256_file
from training.runtime_pipeline import train_runtime, evaluate_runtime, grouped_split, build_pipeline
from training.train import load_dataset


class RuntimePipelineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def prepare(self):
        captures = []
        for group in range(4):
            packets = []
            labels = {}
            for index in range(6):
                p = packet(1000*group+index, b'unit-fixture' + bytes([group,index]))
                p.time = 100 + index
                packets.append(p)
                labels[str(index+1)] = 'BENIGN' if index%2==0 else 'SUSPICIOUS'
            path = self.root / ('capture'+str(group)+'.pcap')
            wrpcap(str(path), packets)
            captures.append(dict(path=path.name, capture_id='c'+str(group), group_id='scenario'+str(group), packet_labels=labels))
        manifest = self.root/'manifest.json'
        manifest.write_text(json.dumps(dict(provenance='Synthetic unit fixtures only; labels are test annotations', captures=captures)), encoding='utf-8')
        dataset = self.root/'runtime.csv'
        build_dataset(manifest, dataset)
        return dataset, manifest

    def test_preparation_reuses_runtime_extractor_and_records_provenance(self):
        dataset, manifest = self.prepare()
        rows, metadata = load_grouped_dataset(dataset)
        self.assertEqual(24, len(rows))
        self.assertEqual(list(FEATURE_NAMES), metadata['features'])
        self.assertEqual(sha256_file(dataset), metadata['sha256'])
        from core.pcap import iter_pcap_batches
        p = next(iter_pcap_batches(self.root/'capture0.pcap'))[0]
        meta = get_packet_metadata(p)
        self.assertEqual(extract_features(p,meta,FlowTracker().observe(p,meta,p.time)), rows[0]['features'])
        with self.assertRaises(FileExistsError):
            build_dataset(manifest, dataset)

    def test_group_disjointness_and_identical_packet_leakage(self):
        dataset, _ = self.prepare()
        rows, _ = load_grouped_dataset(dataset)
        train, test = grouped_split(rows)
        self.assertFalse({rows[i]['group'] for i in train} & {rows[i]['group'] for i in test})
        rows[test[0]]['packet_sha256'] = rows[train[0]]['packet_sha256']
        with self.assertRaisesRegex(ValueError, 'Identical packet leakage'):
            grouped_split(rows)
        for row in rows:
            row['group'] = 'one'
        with self.assertRaisesRegex(ValueError, 'two independent'):
            grouped_split(rows)

    def test_reproducible_training_loader_and_no_refit_evaluation(self):
        dataset, _ = self.prepare()
        a = train_runtime(dataset,self.root/'a')
        b = train_runtime(dataset,self.root/'b')
        self.assertEqual(a['split'], b['split'])
        self.assertEqual(a['evaluation']['confusion_matrix'], b['evaluation']['confusion_matrix'])
        loader = ModelLoader(self.root/'a/threat_model.joblib',self.root/'a/metadata.json')
        self.assertTrue(loader.available, loader.error)
        rows, _ = load_grouped_dataset(dataset)
        result = ThreatDetector(loader).predict(rows[0]['features'])
        self.assertTrue(result['available'])
        with patch.object(type(loader.model), 'fit', side_effect=AssertionError('evaluation refitted model')):
            report = evaluate_runtime(dataset,self.root/'a')
        self.assertEqual(a['evaluation']['confusion_matrix'], report['confusion_matrix'])
        self.assertGreater(report['artifact_bytes'], 0)
        self.assertGreaterEqual(report['batch_seconds_per_packet'], 0)
        self.assertIn('brier_score',report)

    def test_dataset_hash_column_order_finite_values_and_missing_labels(self):
        dataset, _ = self.prepare()
        original = dataset.read_text(encoding='utf-8')
        sidecar = dataset.with_suffix('.csv.metadata.json')
        metadata = json.loads(sidecar.read_text(encoding='utf-8'))
        for kind in ('order','numeric','label','width'):
            rows = list(csv.reader(original.splitlines()))
            if kind == 'order': rows[0][0],rows[0][1] = rows[0][1],rows[0][0]
            if kind == 'numeric': rows[1][0] = 'nan'
            if kind == 'label': rows[1][23] = ''
            if kind == 'width': rows[1].append('unexpected')
            with dataset.open('w',newline='',encoding='utf-8') as handle:
                csv.writer(handle).writerows(rows)
            metadata['sha256'] = sha256_file(dataset)
            sidecar.write_text(json.dumps(metadata),encoding='utf-8')
            with self.assertRaises(ValueError): load_grouped_dataset(dataset)
        dataset.write_text('modified',encoding='utf-8')
        with self.assertRaisesRegex(ValueError,'hash mismatch'): load_grouped_dataset(dataset)

    def test_no_labels_or_cancel_never_leaves_partial_dataset(self):
        _, manifest = self.prepare()
        data = json.loads(manifest.read_text(encoding='utf-8'))
        del data['captures'][0]['packet_labels']
        manifest.write_text(json.dumps(data), encoding='utf-8')
        target = self.root/'bad.csv'
        with self.assertRaisesRegex(ValueError,'explicit'): build_dataset(manifest,target)
        self.assertFalse(target.exists())
        event = threading.Event(); event.set()
        with self.assertRaises(InterruptedError): build_dataset(manifest,target,event)
        self.assertFalse(target.exists())

    def test_training_cancellation_and_model_hash_tampering(self):
        dataset, _ = self.prepare()
        event = threading.Event(); event.set()
        with self.assertRaises(InterruptedError): train_runtime(dataset,self.root/'cancel',cancel_event=event)
        self.assertFalse((self.root/'cancel').exists())
        train_runtime(dataset,self.root/'model')
        model = self.root/'model/threat_model.joblib'
        model.write_bytes(b'tampered')
        with patch('ai.model_loader.joblib.load') as deserialize:
            loader = ModelLoader(model,self.root/'model/metadata.json')
        self.assertFalse(loader.available)
        self.assertIn('hash mismatch',loader.error)
        deserialize.assert_not_called()

    def test_model_candidates_and_legacy_csv_validation(self):
        for family in ('logistic','forest','histogram'):
            self.assertIn('classifier',build_pipeline(family,42).named_steps)
        path=self.root/'legacy.csv'
        with path.open('w',newline='',encoding='utf-8') as handle:
            writer=csv.writer(handle);writer.writerow([*FEATURE_NAMES,'label']);writer.writerow([float('inf')]*23+['BENIGN'])
        with self.assertRaises(ValueError): load_dataset(path)

    def test_probability_alignment_and_prediction_errors(self):
        # A valid classifier may choose a class other than the probability
        # maximum (for example a configured decision threshold).
        class ThresholdModel(CompatibleModel):
            @staticmethod
            def predict(values): return ['BENIGN']
        path=self.root/'model.joblib';path.write_bytes(b'fixture')
        from tests.test_model_loader import ModelLoaderTests
        metadata=self.root/'metadata.json';metadata.write_text(json.dumps(ModelLoaderTests.metadata()),encoding='utf-8')
        with patch('ai.model_loader.joblib.load',return_value=ThresholdModel()):
            loader=ModelLoader(path,metadata)
        self.assertEqual(.1,loader.confidence([0.]*23))
        self.assertFalse(ThreatDetector(loader).predict([float('nan')]*23)['available'])
        with patch.object(loader.model,'predict_proba',return_value=np.array([[float('nan'),1.]])):
            self.assertFalse(ThreatDetector(loader).predict([0.]*23)['available'])
