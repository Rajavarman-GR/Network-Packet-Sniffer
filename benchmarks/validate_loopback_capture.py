"""Explicit local-only capture integration check; needs Npcap/libpcap privileges.

Captures a temporary TCP connection between two sockets on 127.0.0.1.
Run: python -m benchmarks.validate_loopback_capture
"""
import json
import socket
import threading

from core.scapy_bootstrap import scapy, ensure_capture_ready

from core.sniffer import PacketSniffer


def main():
    ensure_capture_ready()
    observed=threading.Event()
    sniffer=PacketSniffer()
    worker_threads=[]
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        listener.listen(1)
        listener.settimeout(5)
        port=listener.getsockname()[1]
        for _ in range(3):
            assert sniffer.start(scapy.conf.loopback_name,lambda packet:None,'tcp port '+str(port))
            worker_threads.append(sniffer.sniffer.thread)
            sniffer.stop()
            assert not worker_threads[-1].is_alive()
        assert sniffer.start(scapy.conf.loopback_name,lambda packet:observed.set(),'tcp port '+str(port))
        worker=sniffer.sniffer.thread
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=5) as client:
                connection,_=listener.accept()
                with connection:
                    client.sendall(b'local capture validation')
                    assert connection.recv(64)==b'local capture validation'
            assert observed.wait(5),'No local TCP packet observed'
        finally:
            sniffer.stop()
        assert not worker.is_alive()
    print(json.dumps(dict(loopback_capture='passed',immediate_start_stop_cycles=3,all_workers_stopped=True)))


if __name__=='__main__':main()
