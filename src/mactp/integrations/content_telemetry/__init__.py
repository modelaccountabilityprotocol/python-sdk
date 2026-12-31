"""Content Telemetry 1.0 (SPUR Coalition) export for MAP records and events.

The mapping is defined by the binding in ``binding/README.md`` (with its schemas in ``binding/schemas``); inputs
are checked by ``checks`` (``validate``, ``validate_stream``). CLI: ``mactp-ct`` (or
``python -m mactp.integrations.content_telemetry``).
"""
from .view import (CITATION_TYPE, CT_EVIDENCE_SCHEME, CT_SCHEMA_VERSION, DEFAULT_TIERS, View, ViewOptions,  # noqa: F401
                   build_view, ct_uuid, derive_measurements, record_digest, record_ref, redact, verify_citation)
