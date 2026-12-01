"""Serial arithmetic within TCP's unambiguous half-sequence space."""


def relative_sequence(sequence, anchor):
    return ((int(sequence) - int(anchor) + (1 << 31)) % (1 << 32)) - (1 << 31)
