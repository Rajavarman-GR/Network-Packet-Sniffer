# Packet intelligence

`core.packet_intelligence.interpret_packet` accepts an existing retained packet row and optional structured decoder result. It returns a plain-language summary, observed facts, security context, and investigation guidance. Application details are included only when the decoder exposed them. The ML result is presented separately from captured facts; confidence is described as predicted-class confidence, never as attack probability. Missing models produce an explicit unavailable state.

The Packet Explorer inspector uses this interpretation by default. Beginner, Analyst, and Technical modes are selectable. The full decoder dialog remains available through **Technical Fields**. These explanations are deterministic templates; no local language model is included.

The V3 behavioral detector records source packet rates, distinct TCP destination ports, and TCP SYN attempts in a bounded rolling window. Sequence thresholds must be reached before a finding is emitted. The inspector labels these as heuristics and includes them separately from a trusted model's prediction. Analyst and Technical levels expose additional decoded application fields; Technical also shows the observed layer information. A packet ID is shown when retained so users can trace a claim to its source packet.

`core.flow_intelligence.explain_flow` summarizes an investigation conversation from retained participants, packet count, bytes, duration, packet IDs, and related TCP stream status when packet IDs intersect. The Network Flows workspace exposes this through **Explain This Flow**. Missing segments and unretained traffic are called out as limitations; connection intent is not guessed.
