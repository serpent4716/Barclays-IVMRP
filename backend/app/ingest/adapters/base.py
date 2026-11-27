"""Base scanner adapter interface."""
import datetime as dt


class ScannerAdapter:
    name = 'base'

    def detect(self, filename: str, content: bytes) -> bool:
        raise NotImplementedError

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        raise NotImplementedError


def default_today() -> str:
    return str(dt.date.today())


SEVERITY_CVSS = {
    'CRITICAL': 9.5,
    'BLOCKER': 9.5,
    'HIGH': 7.8,
    'MAJOR': 7.5,
    'MEDIUM': 5.3,
    'MODERATE': 5.3,
    'MINOR': 3.5,
    'LOW': 3.1,
    'INFO': 1.0,
}
