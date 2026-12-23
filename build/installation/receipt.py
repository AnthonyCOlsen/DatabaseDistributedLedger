"""PR54 receipt encoding and independent comparison. No service or network calls."""
import hashlib
import json
import os
import re
import unicodedata
import uuid

NAME = "uddl-eventlog-installation.v1.json"
FIELDS = {"schema_version", "installation_id", "revision", "deployment_directory",
          "service_account", "service_state_root", "eventlog_directory", "configuration_id"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "invalid JSON constant"))


def canonical(path):
    require(isinstance(path, str) and 0 < len(path.encode("utf-8")) <= 4096
            and not any(unicodedata.category(c) == "Cc" for c in path), "invalid path")
    require(os.path.isabs(path) and os.path.normpath(path) == path and not path.startswith("//"),
            "path must be canonical and local")
    if os.name == "nt":
        require(re.match(r"^[A-Za-z]:\\", path) and ":" not in path[2:] and
                all(not c.endswith((" ", ".")) for c in path[3:].split("\\")), "invalid DOS path")
    return path


def revision(value):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value)
            and int(value) < 2**63, "invalid revision")
    return value


def identifier(value):
    parsed = uuid.UUID(value)
    require(parsed.int and str(parsed) == value, "invalid installation UUID")
    return value


def configuration(data):
    values = [data["installation_id"], data["revision"], data["deployment_directory"],
              data["service_account"]["kind"], data["service_account"]["value"],
              data["service_state_root"], data["eventlog_directory"]]
    h = hashlib.sha256(b"UDDL-EVENTLOG-INSTALLATION-V1\n")
    for value in values:
        encoded = value.encode("utf-8")
        h.update(str(len(encoded)).encode("ascii") + b":" + encoded)
    return h.hexdigest()


def validate(raw, directory):
    require(len(raw) <= 65536 and raw.endswith(b"\n"), "receipt length or LF")
    value = decode(raw)
    require(isinstance(value, dict) and set(value) == FIELDS and
            type(value["schema_version"]) is int and value["schema_version"] == 1, "receipt schema")
    identifier(value["installation_id"])
    revision(value["revision"])
    for key in ("deployment_directory", "service_state_root", "eventlog_directory"):
        canonical(value[key])
    require(value["deployment_directory"] == directory and value["eventlog_directory"] ==
            os.path.join(value["service_state_root"], "eventlog"), "receipt directory binding")
    account = value["service_account"]
    require(isinstance(account, dict) and set(account) == {"kind", "value"}
            and isinstance(account["value"], str), "service account schema")
    if os.name == "posix":
        uid = account["value"]
        require(account["kind"] == "POSIX_UID" and re.fullmatch(r"0|[1-9][0-9]{0,9}", uid)
                and int(uid) < 4294967295, "invalid service UID")
    else:
        raise ValueError("unsupported installation account verifier")
    require(value["configuration_id"] == configuration(value), "configuration digest mismatch")
    return value


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def make(directory, state, account, installation, rev):
    value = dict(schema_version=1, installation_id=installation, revision=rev,
                 deployment_directory=directory, service_account=account, service_state_root=state,
                 eventlog_directory=os.path.join(state, "eventlog"))
    value["configuration_id"] = configuration(value)
    raw = encode(value)
    validate(raw, directory)
    return raw
