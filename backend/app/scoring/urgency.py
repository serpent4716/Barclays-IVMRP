"""Urgency classification."""


def compute_urgency(score, kev, internet_exposed):
    """Emergency = very high risk OR actively exploited and internet-facing."""
    if score >= 80 or (kev and internet_exposed):
        return 'EMERGENCY'
    if score >= 60:
        return 'HIGH'
    if score >= 40:
        return 'MEDIUM'
    return 'LOW'
