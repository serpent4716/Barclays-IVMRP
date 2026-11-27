"""Parser registry for auto-detecting and normalizing scanner output formats."""
from .adapters.sarif import SarifAdapter
from .adapters.trivy import TrivyAdapter
from .adapters.owasp_dc import OwaspDependencyCheckAdapter
from .adapters.sonarqube import SonarQubeAdapter
from .adapters.cyclonedx import CycloneDxAdapter
from .adapters.gitleaks import GitleaksAdapter
from .adapters.nessus import NessusXmlAdapter
from .adapters.qualys_csv import QualysCsvAdapter
from .adapters.generic_json import GenericJsonAdapter
from .adapters.generic_csv import GenericCsvAdapter

ADAPTERS = [
    SarifAdapter(),
    TrivyAdapter(),
    OwaspDependencyCheckAdapter(),
    SonarQubeAdapter(),
    CycloneDxAdapter(),
    GitleaksAdapter(),
    NessusXmlAdapter(),
    QualysCsvAdapter(),
    GenericJsonAdapter(),
    GenericCsvAdapter(),
]


def detect_and_parse(filename: str, content: bytes, mapping: dict | None = None):
    for adapter in ADAPTERS:
        if adapter.detect(filename, content):
            return adapter.name, adapter.parse(content, mapping=mapping)
    raise ValueError('Unable to detect scanner file format')
