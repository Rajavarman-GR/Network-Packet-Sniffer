# Desktop responsibility modules

The original callback implementations and widget layout are preserved through
explicit mixins. `PacketSnifferApp` initializes shared application state, builds
the five workspaces, applies themes/settings and binds shortcuts. Menu, toolbar,
packet table, details/Decoder dialog, overview/statistics, investigation and
status presentation have separate modules. `AppControllerMixin` owns capture,
PCAP, AI and investigation workers, queue polling and shutdown.

These components require a fully initialized application host; they are not
standalone widgets. Public callback names remain compatible. Components use
host attributes explicitly, with no runtime method copying or global host.
This incremental extraction leaves shared host coupling as technical debt.

Tk initialization and polling execute on the GUI thread. Capture callbacks and
worker entry points enqueue data; queues retain existing size/backpressure
limits. Shutdown cancels callbacks and signals workers. Investigation snapshots
copy record mappings before starting a worker, isolating concurrent AI updates.
Packet objects are referenced, not duplicated, and treated as immutable.

`tests/test_gui_components.py` verifies callback ownership, bounded capture
delivery, controls, table ordering/IDs, workspace selection and shutdown using
headless mocks. Interactive visual and driver validation remain separate.
