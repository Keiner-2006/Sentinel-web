"""Adapters for importing normalized, bounded scanner reports."""

from .gitleaks.adapter import normalize as normalize_gitleaks
from .semgrep.adapter import normalize as normalize_semgrep
from .trivy.adapter import normalize as normalize_trivy
from .zap.adapter import normalize as normalize_zap

ADAPTERS = {
    'gitleaks': normalize_gitleaks,
    'semgrep': normalize_semgrep,
    'trivy': normalize_trivy,
    'zap': normalize_zap,
}


def normalize_report(tool, report, metadata=None):
    adapter = ADAPTERS.get(tool)
    if adapter is None:
        raise ValueError('Herramienta no admitida.')
    return adapter(report, metadata or {})
