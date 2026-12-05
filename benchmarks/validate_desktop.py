"""Explicit desktop integration harness using real Tk and synthetic offline PCAPs.

Run with python -m benchmarks.validate_desktop on a host with Tk/display support.
No live traffic is generated or captured by this harness.
Set NPS_DESKTOP_FIXTURE_DIR to an existing writable directory if the project
directory denies creation of temporary PCAP fixtures.
"""
import json
import os
from pathlib import Path
import tempfile
import time
import threading
import tkinter as tk
from unittest.mock import patch

import scapy.main
scapy.main.SCAPY_CACHE_FOLDER = None
import scapy.config
scapy.config._set_conf_sockets = lambda: None
import scapy.all as scapy
scapy.conf.ifaces.reload = lambda: None
import joblib
from sklearn.dummy import DummyClassifier

from ai.model_loader import ModelLoader
from ai.detector import ThreatDetector
from ai.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from gui.main_window import PacketSnifferApp


def pump(root, predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise TimeoutError('Desktop operation did not complete')
        root.update()
        time.sleep(.005)
    root.update()


def main():
    failures, results = [], []
    # Some managed Windows workspaces disallow fixture creation under the repo.
    # An explicit writable parent keeps the harness usable without changing
    # which packets are generated or weakening its assertions.
    fixture_parent = os.environ.get('NPS_DESKTOP_FIXTURE_DIR')
    if fixture_parent is not None:
        parent = Path(fixture_parent).expanduser()
        if not parent.is_dir():
            raise ValueError('NPS_DESKTOP_FIXTURE_DIR must name an existing directory')
    else:
        parent = Path.cwd()
    with tempfile.TemporaryDirectory(dir=parent, prefix='.desktop-validation-') as temporary:
        directory = Path(temporary)
        root = tk.Tk()
        root.withdraw()
        root.report_callback_exception = lambda *error: failures.append(str(error))
        app = PacketSnifferApp(root)
        try:
            assert app.ai_thread is None, 'Harness expects default runtime model to be absent'
            assert len(app.workspace.tabs()) == 7
            assert app.ai_description.cget('text').startswith('ML Model: Not configured')
            results.append('Startup without model; seven actual Tk workspaces constructed')
            first = b'GET /test HTTP/1.1\r\nHo'
            packets = []
            for seq, payload in ((1,first),(1+len(first),b'st: example.test\r\n\r\n'),(1,first)):
                p=scapy.IP(src='192.0.2.1',dst='198.51.100.1')/scapy.TCP(sport=1234,dport=80,seq=seq,flags='A')/scapy.Raw(payload)
                p.time=100+len(packets)
                packets.append(p)
            tls = b'\x16\x03\x03\x00\x04\x02\x00\x00\x00'
            for seq,payload in ((1,tls[:3]),(4,tls[3:])):
                p=scapy.IP(src='192.0.2.1',dst='198.51.100.1')/scapy.TCP(sport=1235,dport=443,seq=seq,flags='A')/scapy.Raw(payload)
                p.time=100+len(packets)
                packets.append(p)
            for seq,payload in ((1,b'GET '),(10,b'HTTP/1.1\r\n\r\n')):
                p=scapy.IP(src='192.0.2.1',dst='198.51.100.1')/scapy.TCP(sport=1236,dport=80,seq=seq,flags='A')/scapy.Raw(payload)
                p.time=100+len(packets)
                packets.append(p)
            small=directory/'small.pcap';scapy.wrpcap(str(small),packets)
            with patch('gui.app_controller.filedialog.askopenfilename',return_value=str(small)):
                app.open_pcap()
            pump(root,lambda:not app.io_busy and not app.investigation_busy)
            assert app.packet_count == len(packets)
            assert app.investigation_data['stream_observations'][0]['host']=='example.test'
            assert app.investigation_data['streams'][0]['retransmissions']>0
            assert app.evidence_tables['TCP Streams'].get_children()
            assert 'Automatically analyzed' in app.critical_summary.cget('text')
            assert app.critical_table.get_children()
            assert app._critical_flows
            first_case = app.critical_table.get_children()[0]
            app.critical_table.selection_set(first_case)
            app._show_critical_case()
            assert 'PRIORITY' in app.critical_details.get('1.0', 'end')
            assert app.critical_table.bind('<Return>')
            app.critical_show_context.set(True)
            app._populate_critical_queue()
            assert app.critical_table.get_children()
            assert any(o['protocol']=='TLS' for o in app.investigation_data['stream_observations'])
            assert any('GAP_DETECTED' in s['properties'] for s in app.investigation_data['streams'])
            first_flow = app.flow_table.get_children()[0]
            app.flow_table.selection_set(first_flow)
            app._explain_selected_flow()
            assert 'Observed' in app.flow_explanation.get('1.0', 'end')
            results.append('PCAP worker, fragmented HTTP/TLS, gaps, retransmission, stream evidence rendering')
            pid=app.packet_manager.records()[0]['id']
            app._jump_to_packet(pid)
            assert app.packet_table.selection()==(str(pid),)
            assert 'WHAT IS THIS PACKET?' in app.packet_details.get('1.0','end')
            app.open_packet_decoder()
            for child in root.winfo_children():
                if isinstance(child,tk.Toplevel):child.destroy()
            results.append('Evidence navigation, packet details, actual Decoder dialog creation')
            app._apply_settings({**app.config,'theme':'light','max_packets':2000})
            app._apply_settings({**app.config,'theme':'dark'})
            export=directory/'summary.json'
            with patch('tkinter.filedialog.asksaveasfilename',return_value=str(export)):
                app.export_investigation_summary()
            assert json.loads(export.read_text())['packet_count']==len(packets)
            results.append('Settings/theme callbacks and privacy-minimized GUI JSON export')

            large=directory/'large.pcap'
            scapy.wrpcap(str(large),packets*1000)
            with patch('gui.app_controller.filedialog.askopenfilename',return_value=str(large)):
                app.open_pcap()
            pump(root,lambda:app.packet_count>=128)
            app.cancel_pcap_load()
            pump(root,lambda:not app.io_busy and not app.investigation_busy,60)
            assert 0<app.packet_count<len(packets)*1000
            large.rename(directory/'cancelled.pcap')
            results.append('Mid-load PCAP cancellation and reader handle release')
            with patch('gui.app_controller.filedialog.askopenfilename',return_value=str(small)):
                app.open_pcap()
            pump(root,lambda:not app.io_busy and not app.investigation_busy)
            assert app.packet_count==len(packets)
            results.append('Second PCAP loading after cancellation')
            app.analyze_retained_packets()
            app.on_closing()
            for worker_name in ('_pcap_thread','_investigation_thread'):
                worker=getattr(app,worker_name,None)
                if worker:worker.join(2)
                assert not worker or not worker.is_alive()
            assert not failures, failures
            results.append('Close with active investigation; worker exit; no Tk callback errors')
        finally:
            if not app._closing:app.on_closing()
        # Temporary trusted synthetic classifier validates the real AI queues
        # without installing or claiming a useful production detector.
        model = DummyClassifier(strategy='most_frequent').fit([[0.]*23,[1.]*23],['BENIGN','SUSPICIOUS'])
        model_path=directory/'fixture.joblib';joblib.dump(model,model_path)
        metadata=directory/'fixture.json'
        metadata.write_text(json.dumps(dict(model_name='synthetic-widget-fixture',model_version='test',
            feature_schema_version=FEATURE_SCHEMA_VERSION,features=list(FEATURE_NAMES),classes=list(model.classes_))))
        loader=ModelLoader(model_path,metadata)
        assert loader.available,loader.error
        root=tk.Tk();root.withdraw()
        root.report_callback_exception=lambda *error:failures.append(str(error))
        with patch('gui.main_window.ThreatDetector',return_value=ThreatDetector(loader)):
            app=PacketSnifferApp(root)
        try:
            app._process_packet(packets[0])
            record=app.packet_manager.records()[0]
            pump(root,lambda:record.get('ai_result') is not None)
            assert record['ai_result']['available']
            for _ in range(100):app._process_packet(packets[0],refresh=False,update_stats=False)
            app.on_closing()
            app.ai_thread.join(2)
            assert not app.ai_thread.is_alive()
            assert not failures,failures
            results.append('Trusted temporary 23-feature classifier through real AI queues; close with AI work pending')
        finally:
            if not app._closing:app.on_closing()
        class DelayedCapture:
            instance = None
            def __init__(self, **kwargs):
                self.ready = threading.Event()
                self.stopped = threading.Event()
                self.exception = None
                self.continue_sniff = False
                self.running = False
                self.started_callback = kwargs['started_callback']
                self.thread = None
                type(self).instance = self
            def start(self):
                def run():
                    self.running = True
                    self.ready.wait(2)
                    self.continue_sniff = True
                    self.started_callback()
                    self.stopped.wait(2)
                    self.running = False
                self.thread = threading.Thread(target=run, daemon=True)
                self.thread.start()
            def stop(self, join=True):
                self.stopped.set()
                if join and self.thread is not threading.current_thread():self.thread.join(1)
        root=tk.Tk();root.withdraw()
        root.report_callback_exception=lambda *error:failures.append(str(error))
        app=PacketSnifferApp(root)
        try:
            with patch('gui.app_controller.validate_interface',return_value=True), \
                 patch('gui.app_controller.resolve_scapy_interface',side_effect=lambda value:value), \
                 patch('core.sniffer.scapy.AsyncSniffer',DelayedCapture):
                app.interface_var.set('fixture-interface')
                app.start_capture()
                assert app.capture_start_pending and app.stop_button.cget('state')=='normal'
                capture=DelayedCapture.instance
                app.stop_capture()
                capture.ready.set()
                pump(root,lambda:not app.capture_start_pending)
                capture.thread.join(1)
                assert not capture.thread.is_alive() and not app.sniffer.running
                with patch('core.sniffer.scapy.AsyncSniffer',side_effect=PermissionError('Access denied')):
                    app.start_capture()
                    pump(root,lambda:not app.capture_start_pending)
                    dialogs=[child for child in root.winfo_children() if isinstance(child,tk.Toplevel)]
                    assert dialogs and dialogs[-1].title()=='Capture permission denied'
                    for dialog in dialogs:dialog.destroy()
                app.start_capture()
                closing_capture=DelayedCapture.instance
                app.on_closing()
                closing_capture.ready.set()
                closing_capture.thread.join(1)
                assert not closing_capture.thread.is_alive()
            assert not failures,failures
            results.append('Tk capture startup remains responsive; stop, permission failure, retry, and close clean up workers')
        finally:
            if not app._closing:app.on_closing()
        # A slow native interface reload must not hold the Tk thread or PCAP
        # controls hostage after the user cancels capture startup.
        root=tk.Tk();root.withdraw()
        app=PacketSnifferApp(root)
        blocked_init=threading.Event()
        entered_init=threading.Event()
        try:
            def wait_for_driver():
                entered_init.set()
                blocked_init.wait(5)
            with patch('gui.app_controller.validate_interface',return_value=True), \
                 patch('gui.app_controller.ensure_capture_ready',side_effect=wait_for_driver):
                app.interface_var.set('fixture-interface')
                app.start_capture()
                pump(root,entered_init.is_set)
                app.stop_capture()
                root.update()
                assert app.open_pcap_button.cget('state')=='normal'
                started=time.perf_counter()
                app.on_closing()
                assert time.perf_counter()-started < 1.0
            blocked_init.set()
            app.capture_start_thread.join(1)
            assert not app.capture_start_thread.is_alive()
            results.append('Blocked driver initialization: Tk cancellation, PCAP availability, and bounded shutdown')
        finally:
            blocked_init.set()
            if not app._closing:app.on_closing()
    print(json.dumps({'passed':results,'callback_errors':failures},indent=2))


if __name__=='__main__':main()
