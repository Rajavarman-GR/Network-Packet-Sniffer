"""Validated resource limits. Byte limits measure payload, not Python RSS."""
from dataclasses import dataclass, fields
import math


@dataclass(frozen=True)
class ReassemblyLimits:
    max_connections: int = 512
    max_stream_bytes: int = 262144
    max_total_bytes: int = 8388608
    max_segments: int = 256
    inactive_seconds: float = 300.0
    max_completed: int = 128
    max_output_bytes: int = 65536
    max_packet_refs: int = 20000

    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not math.isfinite(value) or value <= 0):
                raise ValueError(field.name + ' must be positive and finite')
            if field.name != 'inactive_seconds' and not isinstance(value, int):
                raise ValueError(field.name + ' must be an integer')
