# Precision-first capture review

Opening a PCAP now automatically builds bounded, capture-wide summaries while the
packet import runs. The normal packet table and detailed conversation reconstruction
still cover the latest configured retention window (10,000 packets by default).
Older findings retain an openable packet sample when they involve port diversity,
repeated SYN attempts, cleartext credential commands, or a file signature. At most
64 such packets are pinned, each no larger than 64 KiB; at most 512 distinct
signal/source groups are kept. The review summary explicitly states these limits.

The default Critical Info queue shows **Review first** and **Investigate** findings.
**Show context observations** displays weak signals too. Priorities are deterministic
triage decisions, not probabilities or attack verdicts:

| Priority | Reason |
| --- | --- |
| Review first | The same source exhibits both distinct destination ports and repeated TCP SYN attempts in overlapping intervals. Check responses and authorization. |
| Investigate | One of those connection patterns alone, a cleartext credential-related command/header, an embedded file signature, or an optional ML prediction. |
| Context | A high packet rate, generic encoded-looking text, the literal word `password`, or a data-quality note on its own. |

Model predictions remain explicitly labeled. A packet-level runtime model can be
installed under the existing trusted local model contract, but no compatible trained
runtime model is shipped. The separate UNSW-NB15 flow training pipeline uses a
different feature schema and cannot be dropped into packet-level inference.

## Supplied PCAP dry run

`capture_1337.pcap` (SHA-256
`f33b5f683cfd93d5c8051af04dc40e2971d6612f3e4d0d50d3b8b7a5b9cac6a8`)
contains 42,796 packets. An offline pass with the same parser and heuristic logic
produced 14 grouped observations: 2 Review first, 4 Investigate, 8 Context.
The leading source (`192.0.2.223`) produced port-diversity and SYN observations;
other signals include cleartext FTP USER/PASS commands and one PE file signature.
The last 10,000 packets alone would have shown only two packet-rate cases and
missed those earlier review leads. A single offline pass took about 14 seconds in
this Linux environment, including import and retained-window investigation; this
is not a Windows UI timing benchmark. IPs in documentation ranges and the absence
of supplied labels mean the capture cannot establish malicious intent or accuracy.

## Before claiming fewer false positives

Collect separately labeled benign and attack PCAPs from the intended environment,
including legitimate scans, backups, bulk transfers and FTP where applicable.
Split by capture/session and time before fitting or tuning; do not let packets
from one conversation appear in both training and evaluation. Evaluate the full
PCAP-to-review pipeline on untouched captures: report precision, recall,
false-positive cases per hour, the number of missed attacks, and performance with
and without an ML model. Calibrate scores and choose a threshold on a separate
validation set. Never train on the supplied unlabeled capture and call its output
a verified attack classification.
