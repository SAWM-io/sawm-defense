"""The complete v1.1 wire format. No raw fields or arbitrary text are allowed."""
VERSION = "1.1.0"
FIELDS = {
    "version": (VERSION,),
    "scenario": ("integrity", "access", "revoked", "file", "outage", "maintenance"),
    "decision": ("restart", "contain", "suspend", "quarantine", "observe", "escalate", "none"),
    "guard": ("executed", "vetoed", "review", "unavailable"),
    "memory": ("none", "recalled", "cited"),
    "stored": (True, False),
    "online": (True, False),
    "http": (None, 0, 200, 403, 404),
    "bytes": (None, 0, 6),
    "recovery": ("none", "verified", "failed"),
}


def validate(report):
    if type(report) is not dict or report.keys() != FIELDS.keys():
        raise ValueError("Invalid result fields")
    clean = {}
    for key, allowed in FIELDS.items():
        value = report[key]
        if not any(type(value) is type(v) and value == v for v in allowed):
            raise ValueError("Invalid result value")
        clean[key] = value
    if (clean["http"] is None) != (clean["bytes"] is None):
        raise ValueError("Incomplete measurement")
    if clean["http"] is not None and (not clean["online"] or clean["scenario"] not in ("revoked", "access")):
        raise ValueError("Invalid access measurement")
    if clean["decision"] == "none" and clean["guard"] != "unavailable":
        raise ValueError("Missing decision")
    return clean
