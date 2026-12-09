from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from pe_engine.evidence import collect, collect_anomalies, validate_ioc
from pe_engine.features import FEATURE_NAMES, N_FEATURES, Analysis, analyze
from pe_engine.knowledge import API_RULES, BEHAVIORS, STRING_RULES, TECHNIQUES, norm_api
from pe_engine.report import build, render
from pe_engine.textsafe import code, defang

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


# ---- 파일에서 나온 값이 글 보고서에서 Markdown 으로 해석되지 않는가

def _outside_code_spans(text: str) -> str:
    """코드 표기 밖에 남는 글자만 돌려준다(CommonMark 규칙: 같은 길이의 백틱 줄이 닫는다)."""
    out = []
    for line in text.splitlines():
        i = 0
        while i < len(line):
            if line[i] != "`":
                out.append(line[i])
                i += 1
                continue
            j = i
            while j < len(line) and line[j] == "`":
                j += 1
            n, k, close = j - i, j, -1
            while k < len(line):
                if line[k] != "`":
                    k += 1
                    continue
                e = k
                while e < len(line) and line[e] == "`":
                    e += 1
                if e - k == n:
                    close = e
                    break
                k = e
            if close < 0:          # 닫는 줄이 없으면 백틱은 그냥 글자다
                out.append(line[i:j])
                i = j
            else:
                i = close
        out.append("\n")
    return "".join(out)


def test_outside_code_spans_helper():
    assert _outside_code_spans("a `b` c ``d`e`` f") == "a  c  f\n"
    assert _outside_code_spans("a `b c") == "a `b c\n"


def test_code_span_cannot_be_closed_from_inside():
    assert code("abc") == "`abc`"
    assert code("a`b") == "``a`b``"
    assert code("`x`") == "`` `x` ``"
    assert code("a``b`") == "``` a``b` ```"
    assert code("a\x1b[31mb\u202ec\nd") == "`a\\x1b[31mb\\u202ec\\x0ad`"
    for hostile in ("`", "``", "x`y``z```", "![a](b)", "<script>", " lead", "한글 이름"):
        assert _outside_code_spans("앞 " + code(hostile) + " 뒤") == "앞  뒤\n"


def test_defang():
    assert defang("url", "http://a.example.com/x.png?u=https://b.example") == "hxxp://a[.]example[.]com/x.png?u=hxxps://b.example"
    assert defang("url", "FTP://user@h.example/") == "fxp://user[@]h[.]example/"
    assert defang("ipv4", "203.0.113.7") == "203[.]0[.]113[.]7"
    assert defang("email", "a.b@example.com") == "a.b[@]example[.]com"
    assert "http://" not in defang("registry", "see http://x.example")


def test_file_strings_cannot_inject_markdown_into_the_report(tmp_path):
    path = tmp_path / "n`![f](x)<b>.txt".replace("<", "(").replace(">", ")")   # Windows 가 허용하는 글자만
    path.write_bytes(b"plain text, not a program\x00"
                     b"cmd /c echo ![x](http://collector.example.invalid/p.png) `y` ``z``\x00"
                     b"<img src=http://collector.example.invalid/q>\x00"
                     b"http://update.example.invalid/a?b=1)](http://collector.example.invalid/r\x00")
    rep = build(path, SimpleNamespace(variant="stub"))     # PE 가 아니면 모델을 쓰지 않는다
    assert rep["verdict"]["label"] == "판정 불가" and rep["verdict"]["detail"]
    assert any(i["value"].startswith("http://collector.example.invalid") for i in rep["iocs"])   # JSON 은 원래 값
    text = render(rep)
    assert "hxxp://collector[.]example[.]invalid/p.png" in text
    assert "http://" not in text
    outside = _outside_code_spans(text)
    for needle in ("collector", "update.example", "![", "](", "<img", "echo"):
        assert needle not in outside, needle


def test_hostile_names_are_quoted_in_the_rendered_report():
    rep = {
        "engine": {"name": "pe-static-engine", "version": "0", "model_variant": "stub"},
        "file": {"name": "invoice\u202etxt.exe", "size": 1, "sha256": "0" * 64},
        "verdict": {"label": "판정 불가", "score": None, "reason": "이유", "detail": "<b>bold</b> [a](b)"},
        "behaviors": [
            {"behavior": "regmod", "label": "레지스트리 수정", "strength": "보통", "weight_sum": 3, "caution": "",
             "techniques": [{"id": "T1112", "name": "Modify Registry"}],
             "support": [{"type": "import", "dll": "[a](b).dll", "function": "<script>", "weight": 3}]},
            {"behavior": "exec", "label": "다른 프로그램 실행", "strength": "약함", "weight_sum": 1, "caution": "",
             "techniques": [{"id": "T1106", "name": "Native API"}],
             "support": [{"type": "import", "dll": "k.dll", "function": "![i](u)", "weight": 1}]},
        ],
        "anomalies": [],
        "iocs": [{"kind": "url", "value": "http://h.example.invalid/`x`", "offset": 1, "status": "verified", "note": "설명"}],
        "limits": [],
    }
    text = render(rep)
    assert "\u202e" not in text and "\\u202e" in text
    outside = _outside_code_spans(text)
    for needle in ("<script>", "<b>", "[a](b)", "![i](u)", "h.example", "h[.]example"):
        assert needle not in outside, needle


def test_section_names_are_quoted_in_evidence_text():
    sec = {"name": "<a>`![", "raw_offset": 0, "raw_size": 16, "vaddr": 4096, "vsize": 16, "entropy": 0.0,
           "exec": True, "write": True, "rsrc": False, "truncated": True, "has_ep": True}
    other = dict(sec, name=".text", write=False, truncated=False, has_ep=False)
    an = Analysis(size=64, pe_ok=True, sections=[other, sec], info={"entry_point_rva": 4096})
    texts = [a["text"] for a in collect_anomalies(an)]
    assert len(texts) == 3 and all("<a>" in t for t in texts)
    assert "<a>" not in _outside_code_spans("\n".join(texts))
