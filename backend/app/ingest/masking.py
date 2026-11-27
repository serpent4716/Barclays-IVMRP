"""Secret masking boundary (Phase 4)."""


def mask_secret(value):
    return '****' if value else ''
