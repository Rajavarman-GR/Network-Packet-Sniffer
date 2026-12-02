# Packet intelligence

`core.packet_intelligence.interpret_packet` accepts an existing retained packet row and optional structured decoder result. It returns a plain-language summary, observed facts, security context, and investigation guidance. Application details are included only when the decoder exposed them. The ML result is presented separately from captured facts; confidence is described as predicted-class confidence, never as attack probability. Missing models produce an explicit unavailable state.

The Packet Explorer inspector uses this interpretation by default. Beginner, Analyst, and Technical modes are selectable. The full decoder dialog remains available through **Technical Fields**. These explanations are deterministic templates; no local language model is included.
