from pathlib import Path

import numpy as np
import pytest

from pe_engine.evidence import collect, validate_ioc
from pe_engine.features import FEATURE_NAMES, N_FEATURES, analyze
from pe_engine.knowledge import API_RULES, BEHAVIORS, STRING_RULES, TECHNIQUES, norm_api

NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


def test_feature_names_are_unique_and_safe():
    assert len(set(FEATURE_NAMES)) == N_FEATURES
    assert not any(c in n for n in FEATURE_NAMES for c in '"[]{}:, ')


def test_knowledge_tables_are_consistent():
    for beh, _ in API_RULES.values():
        assert beh in BEHAVIORS
    for beh, _, _ in STRING_RULES:
        assert beh in BEHAVIORS
    for _, techs, _ in BEHAVIORS.values():
        assert techs and all(t in TECHNIQUES for t in techs)


def test_non_pe_input_gets_a_vector_but_no_pe_flag():
    an = analyze(b"hello, this is a plain text file, not an executable\n" * 50)
    assert not an.pe_ok and an.error
    assert an.vector.shape == (N_FEATURES,) and np.isfinite(an.vector).all()
    assert an.vector[FEATURE_NAMES.index("gen.pe_ok")] == 0
    assert analyze(b"").vector.shape == (N_FEATURES,)


def test_string_evidence_points_at_the_real_file_offset():
    wide = "powershell -nop -w hidden -enc AAAA".encode("utf-16le")
    data = (b"\x00" * 100 + b"cmd.exe /c vssadmin delete shadows /all /quiet\x00" + b"\x01" * 37
            + wide + b"\x00\x00" + b"http://203.0.113.77/gate.php\x00http://crl.microsoft.com/a.crl\x00")
    an = analyze(data)
    for beh in ("recovery", "cmdshell", "powershell"):
        assert beh in an.behavior_strings
    value, offset, _ = an.behavior_strings["cmdshell"][0]
    assert data[offset:offset + 7] == b"cmd.exe"
    _, woff, _ = max(an.behavior_strings["powershell"], key=lambda it: it[2])
    assert data[woff:woff + 20] == "powershell".encode("utf-16le")
    iocs = {i["value"]: i for i in collect(an)["iocs"]}
    assert iocs["http://203.0.113.77/gate.php"]["status"] == "valid-unverified"   # 문서용 예약 대역
    assert iocs["http://crl.microsoft.com/a.crl"]["status"] == "valid-unverified"
    off = iocs["http://203.0.113.77/gate.php"]["offset"]
    assert data[off:off + 7] == b"http://"


@pytest.mark.parametrize("kind,value,status", [
    ("ipv4", "8.8.8.8", "verified"),
    ("ipv4", "10.0.0.1", "valid-unverified"),
    ("ipv4", "6.1.0.0", "valid-unverified"),
    ("ipv4", "1.2.3.4", "valid-unverified"),
    ("ipv4", "2.5.29.14", "valid-unverified"),
    ("ipv4", "93.184.216.34", "verified"),
    ("url", "http://update.example-host.top/a?b=1", "verified"),
    ("url", "http://ocsp.digicert.com", "valid-unverified"),
    ("url", "http://not a host/", "invalid"),
    ("email", "someone@example-host.top", "verified"),
])
def test_ioc_labels(kind, value, status):
    assert validate_ioc(kind, value)[0] == status


def test_api_names_are_normalised():
    assert norm_api("ZwUnmapViewOfSection") == "ntunmapviewofsection"
    assert norm_api("RegSetValueExW") == "regsetvalueex"
    assert norm_api("CreateFileW") == "createfilew"


@pytest.mark.skipif(not NOTEPAD.exists(), reason="Windows 시스템 파일이 없다")
def test_real_pe_is_parsed():
    an = analyze(NOTEPAD.read_bytes())
    assert an.pe_ok, an.error
    assert an.imports and an.sections and an.info["pe_kind"] in ("PE32", "PE32+")
    v = dict(zip(FEATURE_NAMES, an.vector))
    assert v["gen.n_sections"] == len(an.sections) and v["imp.n_funcs"] == len(an.imports)
    assert 0 < v["gen.file_entropy"] <= 8
    assert v["gen.has_rich_header"] == 1 and v["env.timestamp_year"] > 1990
    assert abs(sum(v[f"byte.hist_{i:02x}"] for i in range(256)) - 1) < 1e-4
    assert abs(sum(v[n] for n in FEATURE_NAMES if n.startswith("bent.")) - 1) < 1e-4
    assert isinstance(collect(an)["behaviors"], list)
