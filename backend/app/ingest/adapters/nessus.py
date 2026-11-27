"""Nessus .nessus XML scanner adapter."""
import xml.etree.ElementTree as ET
from .base import ScannerAdapter, default_today


class NessusXmlAdapter(ScannerAdapter):
    name = 'nessus'

    def detect(self, filename: str, content: bytes) -> bool:
        head = content[:500].decode('utf-8', errors='ignore')
        return filename.lower().endswith('.nessus') or '<NessusClientData_v2' in head

    def parse(self, content: bytes, mapping: dict | None = None) -> list[dict]:
        root = ET.fromstring(content.decode('utf-8', errors='ignore'))
        records = []
        for host_el in root.findall('.//ReportHost'):
            host_name = host_el.attrib.get('name', '')
            for item in host_el.findall('ReportItem'):
                severity = int(item.attrib.get('severity', '0'))
                if severity == 0:
                    continue
                cve_el = item.find('cve')
                cve_id = cve_el.text.strip() if cve_el is not None and cve_el.text else f"NESSUS-{item.attrib.get('pluginID')}"
                cvss_el = item.find('cvss3_base_score')
                if cvss_el is None:
                    cvss_el = item.find('cvss_base_score')
                cvss = float(cvss_el.text.strip()) if cvss_el is not None and cvss_el.text else min(10.0, severity * 2.5)
                records.append({
                    'cve_id': cve_id,
                    'host': host_name,
                    'first_seen': default_today(),
                    'title': item.attrib.get('pluginName') or cve_id,
                    'cvss_score': cvss,
                    'cwe': 'CWE-Other',
                    'category': 'os',
                })
        return records
