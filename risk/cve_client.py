# risk/cve_client.py


from typing import List, Dict, Optional


def search_cves(keyword: str, max_results: int = 3) -> List[Dict[str, Optional[float]]]:
    return []


def search_cves_by_cpe(
    device_cpe: str,
    max_results: int = 10,
) -> List[Dict[str, Optional[float]]]:
    return []


def cvss_to_severity(score: Optional[float]) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "low"
