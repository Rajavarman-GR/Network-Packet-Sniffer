# Bounded TCP reconstruction

`core.reassembly.StreamManager.add(packet, packet_id)` accepts IPv4/IPv6 TCP
segments with real source IDs. `snapshots()` returns connection lifetime IDs,
direction IDs, packet references, timestamp bounds, independent evidence
properties, positioned chunks and a contiguous prefix. Packet decoding remains
unchanged; `core.reassembly.protocols.decode_stream(snapshot)` is opt-in.

Connection keys canonicalize endpoint pairs plus TCP. New initial SYN sequence
numbers, closed connections and inactivity distinguish tuple reuse. Duplicate
initial SYNs retain the lifetime. FIN consumes one sequence number outside the
payload; SYN shifts the payload origin. Both FINs or RST retire a connection.
Mid-session captures cannot reliably distinguish lifetimes without a new SYN
or timeout, and are explicitly partial. Sequence arithmetic supports wraparound
within the TCP half-sequence space (less than 2^31 bytes from the anchor).

Sorted intervals preserve the first observed byte at every offset. Duplicate
and conflicting overlaps are counted; conflicts remain visible. Gaps are
reported as half-open relative ranges. Parsing never joins across gaps. An
unseen tail without FIN cannot be detected and is reported partial. Completion
means captured sequence coverage, not proof of successful delivery/ACKs.

## Limits

`ReassemblyLimits` validates positive finite settings: 512 active connections,
256 KiB per direction, 8 MiB total retained payload, 256 disjoint intervals per
direction, 300 seconds inactivity, 128 completed connections, 64 KiB output per
direction and 20,000 packet references per direction. All insertion paths enforce
the limits. Adjacent ranges coalesce. Interval overflow rejects the new bytes;
byte overflow retains a prefix and marks truncation. Oldest active connections
retire on connection pressure. Completed retention is FIFO; discarded lifetime
counts remain visible. Payload limits include completed buffers; oldest
completed records are discarded before current insertion is truncated.

Byte caps are payload accounting, not total process RSS. Python objects,
references and snapshot copies add bounded overhead. A single incoming Scapy
packet is already materialized by the caller. Cancellation is checked before
each insertion. Timestamps advance a monotonic capture watermark for expiry.
Retained payload bytes are tracked incrementally; retirement preserves the
count and removal of completed connections subtracts their retained bytes.

HTTP interpretation covers the first HTTP/1.x header block and declared body
incompleteness. It does not frame pipelined/chunked messages. TLS inspection
frames up to 128 records and reconstructs handshake messages across records;
visible ClientHello SNI is extracted when available. No decryption, ECH
recovery, IP-fragment reassembly, TCP endpoint emulation or ACK validation is
provided. IP fragments are rejected rather than misrepresented as TCP bytes.

Synthetic tests cover ordered/out-of-order data, wraparound, overlapping and
duplicate retransmissions, gaps, SYN/FIN/RST, reuse, IPv6, expiry, memory/output/
reference/interval limits, cancellation and fragmented HTTP/TLS.
