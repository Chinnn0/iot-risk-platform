from dataclasses import dataclass
from typing import Optional


@dataclass
class OpenPort:
    port: int
    service: Optional[str] = None
    banner: Optional[str] = None


@dataclass
class Finding:
    severity: str          # critical / high / medium / low
    category: str          # HTTP_HTTPS / TLS_WEAK / TELNET_OPEN ...
    port: Optional[int]
    service: Optional[str]
    description: str
    evidence: str
    suggestion: str
