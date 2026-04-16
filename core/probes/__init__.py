from core.probes.banner_probe import BannerProbe
from core.probes.http_probe import HTTPProbe
from core.probes.tls_probe import TLSProbe

PROBE_REGISTRY = [
    HTTPProbe(),
    TLSProbe(),
    BannerProbe(),
]
