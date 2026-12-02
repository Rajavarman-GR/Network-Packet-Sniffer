# V3 audit snapshot

Current HEAD at audit start: `7af6265` on `feature/advanced-forensics-ai-workbench`; working tree clean. Development branch: `feature/v3-ai-first-modern-ui`.

The existing application uses Tkinter/ttk, Scapy, bounded capture and AI queues, a 23-feature runtime model schema, and a separate UNSW research pipeline. Tkinter remains the lowest-risk UI framework for this iteration because the existing views and tests depend on Tk widgets; migration would require replacing the controller and validation surface.

Baseline `python -m unittest discover -s tests -t . -q` ran 149 tests and reported 73 errors in this environment. Many test fixtures could not write inside `tests/.test-tmp` because of filesystem permissions. Python 3.14 also lacks `sklearn`, which prevents imports in training tests. These are environment failures, not confirmed application defects. `python -m compileall -q .` could not inspect those inaccessible temporary directories. Focused new tests pass.

Confirmed usability defect: selecting a packet populated the inspector with raw fields, payload, and hex before explaining its behavior. Root cause: `gui/details_panel.py` assembled a raw dump as the default selection view. Reproduction: select any packet in Packet Explorer; the panel begins with AI scores and then raw fields. Fix: default inspector now shows deterministic interpretation, observed facts, security limitations, and a next step. Technical fields remain available through the decoder action and Technical mode. Regression coverage: `tests/test_packet_intelligence.py`.

The full redesign, live capture validation, synthetic 1k/10k/50k performance runs, and visual GUI review remain unverified. No trained runtime model was present, and no ML prediction or performance figure was fabricated.
