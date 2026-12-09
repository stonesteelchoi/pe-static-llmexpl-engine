"""파일 하나에 대한 구조화 보고서(JSON)와 사람이 읽는 글.

보고서는 판정(answer)과 근거(reasoning)를 나눠 싣는다. 근거는 두 층이다.
  1) 모델이 본 근거: TreeSHAP 기여도. 모델이 실제로 계산에 쓴 값이다.
  2) 파일에서 확인되는 증거: 임포트·문자열·구조. 모델과 무관하게 파일에 있는 사실이다.
글은 정해진 틀에 값을 채워 만든다. 생성 모델을 쓰지 않으므로 없는 내용을 지어내지 않는다.

파일에서 나온 값(파일 이름, 임포트, 문자열, IoC, 해석 오류 글)은 글 보고서에서 코드
표기로 감싸고 URL 은 무력화해 적는다(textsafe.py). JSON 에는 원래 값을 둔다.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np

from . import __version__
from .evidence import collect
from .features import analyze, group_of
from .knowledge import BEHAVIORS
from .model import Engine
from .textsafe import code, defang, defang_schemes

GROUP_LABELS = {
    "gen": "파일·헤더 일반", "sec": "섹션 구조", "imp": "임포트", "str": "문자열",
    "env": "빌드 환경·서명", "imph": "임포트 함수 조합(해시)", "byte": "바이트 값 분포",
    "bent": "구간별 엔트로피 분포",
}
BULK_GROUPS = ("imph", "byte", "bent")   # 개별 특징에 이름 뜻이 없어 묶음으로만 보여 준다
LABELS = {
    "gen.pe_ok": "PE 해석 성공", "gen.file_size": "파일 크기(바이트)",
    "gen.size_of_image": "메모리에 올렸을 때 크기", "gen.size_of_headers": "헤더 크기",
    "gen.image_to_file_ratio": "메모리 크기 / 파일 크기", "gen.file_entropy": "파일 전체 엔트로피",
    "gen.overlay_size": "오버레이 크기", "gen.overlay_ratio": "오버레이 비율",
    "gen.overlay_entropy": "오버레이 엔트로피", "gen.n_sections": "섹션 수",
    "gen.n_data_dirs": "데이터 디렉터리 수", "gen.n_exports": "익스포트 함수 수",
    "gen.is_dll": "DLL 여부", "gen.is_dotnet": ".NET 여부", "gen.has_debug": "디버그 정보 있음",
    "gen.has_tls": "TLS 영역 있음", "gen.has_resources": "리소스 있음",
    "gen.has_reloc": "재배치 정보 있음", "gen.has_delay_imports": "지연 임포트 있음",
    "gen.has_load_config": "로드 설정 있음", "gen.has_rich_header": "Rich 헤더 있음",
    "gen.checksum_zero": "체크섬이 0", "gen.relocs_stripped": "재배치 제거됨",
    "gen.entry_in_last_section": "진입점이 마지막 섹션", "gen.entry_outside_sections": "진입점이 섹션 밖",
    "gen.entry_section_writable": "진입점 섹션이 쓰기 가능",
    "gen.entry_section_not_exec": "진입점 섹션에 실행 권한 없음",
    "sec.n_exec": "실행 섹션 수", "sec.n_write": "쓰기 가능 섹션 수", "sec.n_rwx": "쓰기+실행 섹션 수",
    "sec.n_zero_raw": "파일 크기 0인 섹션 수", "sec.n_empty_name": "이름 없는 섹션 수",
    "sec.n_nonstandard_name": "표준이 아닌 섹션 이름 수", "sec.n_packer_name": "패커 섹션 이름 수",
    "sec.n_truncated": "파일 끝을 넘는 섹션 수", "sec.exec_raw_bytes": "실행 섹션 바이트",
    "sec.exec_frac": "실행 섹션이 파일에서 차지하는 비율", "sec.exec_entropy_max": "실행 섹션 최대 엔트로피",
    "sec.exec_entropy_mean": "실행 섹션 평균 엔트로피", "sec.data_raw_bytes": "데이터 섹션 바이트",
    "sec.data_entropy_max": "데이터 섹션 최대 엔트로피", "sec.rsrc_raw_bytes": "리소스 섹션 바이트",
    "sec.rsrc_frac": "리소스가 파일에서 차지하는 비율", "sec.rsrc_entropy_max": "리소스 섹션 최대 엔트로피",
    "sec.entropy_max": "섹션 최대 엔트로피", "sec.entropy_min": "섹션 최소 엔트로피",
    "sec.entropy_mean": "섹션 평균 엔트로피", "sec.n_high_entropy": "엔트로피 7 초과 섹션 수",
    "sec.high_entropy_frac": "엔트로피 7 초과 섹션의 비율", "sec.vratio_max": "메모리/파일 크기 비의 최댓값",
    "sec.entry_entropy": "진입점 섹션 엔트로피", "sec.entry_raw_bytes": "진입점 섹션 바이트",
    "sec.entry_index_frac": "진입점 섹션의 순서(0=처음, 1=마지막)",
    "imp.n_dlls": "임포트 DLL 수", "imp.n_funcs": "임포트 함수 수", "imp.n_ordinal": "번호로만 가져온 함수 수",
    "imp.ordinal_frac": "번호 임포트 비율", "imp.n_api_ms": "api-ms 계열 DLL 수",
    "imp.n_suspicious": "행위 표에 걸린 함수 수",
    "str.n_strings": "문자열 수", "str.mean_len": "문자열 평균 길이", "str.max_len": "가장 긴 문자열",
    "str.printable_frac": "문자열이 차지하는 비율", "str.n_wide": "UTF-16 문자열 수",
    "str.n_url": "URL 수", "str.n_ipv4": "IP 주소 모양 문자열 수", "str.n_email": "메일 주소 수",
    "str.n_onion": "onion 주소 수", "str.n_registry": "레지스트리 경로 수", "str.n_path": "파일 경로 수",
    "str.n_b64": "긴 base64 모양 문자열 수", "str.n_useragent": "User-Agent 문자열 수",
    "str.embedded_pe": "안에 들어 있는 다른 PE 수",
    "env.timestamp_year": "빌드 연도", "env.timestamp_zero": "빌드 시각이 0",
    "env.linker_major": "링커 주 버전", "env.linker_minor": "링커 부 버전",
    "env.signed": "서명 영역 있음", "env.cert_size": "서명 영역 크기", "env.is_pe32plus": "64비트(PE32+)",
}


def describe(name: str) -> str:
    if name in LABELS:
        return LABELS[name]
    head, _, tail = name.partition(".")
    if tail.startswith("b.") and tail[2:] in BEHAVIORS:
        kind = "임포트 함수 수" if head == "imp" else "문자열 패턴 수"
        return f"{BEHAVIORS[tail[2:]][0]} 관련 {kind}"
    if head == "imp" and tail.startswith("dll."):
        return f"{tail[4:]}.dll 임포트 여부"
    if head == "sec" and tail.startswith("has_"):
        return f".{tail[4:]} 섹션 있음"
    return name


def _reasons(engine: Engine, vector: np.ndarray, contrib: np.ndarray, top: int = 8) -> dict:
    x = vector[engine.used]
    items: list[dict] = []
    bulk: dict[str, float] = {}
    by_group: dict[str, float] = {}
    for name, value, c in zip(engine.names, x, contrib):
        g = group_of(name)
        by_group[g] = by_group.get(g, 0.0) + float(c)
        if g in BULK_GROUPS:
            bulk[g] = bulk.get(g, 0.0) + float(c)
        elif c != 0:
            items.append({"feature": name, "label": describe(name), "value": float(value), "contribution": float(c)})
    items += [{"feature": f"{g}.*", "label": GROUP_LABELS[g] + " (묶음 합계)", "value": None, "contribution": c}
              for g, c in bulk.items() if c != 0]
    pos = sorted((i for i in items if i["contribution"] > 0), key=lambda i: -i["contribution"])[:top]
    neg = sorted((i for i in items if i["contribution"] < 0), key=lambda i: i["contribution"])[:top]
    return {"unit": "로그 오즈", "toward_malicious": pos, "toward_benign": neg,
            "by_group": {g: round(v, 4) for g, v in sorted(by_group.items(), key=lambda kv: -abs(kv[1]))}}


def build(path: Path, engine: Engine) -> dict:
    data = Path(path).read_bytes()
    an = analyze(data)
    rep: dict = {
        "engine": {"name": "pe-static-engine", "version": __version__, "model_variant": engine.variant},
        "file": {"name": Path(path).name, "size": an.size, "sha256": hashlib.sha256(data).hexdigest(), **an.info},
    }
    if not an.pe_ok:
        rep["verdict"] = {"label": "판정 불가", "score": None,
                          "reason": "PE 파일로 해석되지 않아 점수를 내지 않는다", "detail": an.error}
    else:
        contrib, base = engine.contributions(an.vector)
        score = engine.score(an.vector)
        rep["verdict"] = {"label": engine.label(score), "score": score,
                          "thresholds": {"malicious_at_or_above": engine.thr_mal, "benign_at_or_below": engine.thr_ben}}
        rep["reasoning"] = {"base_value": base, **_reasons(engine, an.vector, contrib)}
        rep["explanation_check"] = engine.explanation_check(an.vector, contrib)
        if an.error:
            rep["verdict"]["warning"] = an.error
    rep.update(collect(an))
    rep["limits"] = [
        "정적 분석만 한다. 실행 중에 풀리는 코드나 내려받는 내용은 보지 못한다.",
        "행위 증거는 그 기능을 가졌다는 뜻이지 악의가 있다는 뜻이 아니다.",
        "IoC의 verified 는 파일 안에 있고 형식이 유효하다는 뜻이다. 외부 조회는 하지 않는다.",
        "점수는 학습 데이터셋의 분포에 맞춰져 있다. 다른 출처의 파일에서는 문턱이 맞지 않을 수 있다.",
    ]
    return rep


def _fmt(value) -> str:
    if value is None:
        return ""
    value = float(value) + 0.0   # -0.0 을 0 으로
    return f"{value:.0f}" if value.is_integer() else f"{value:.3g}"


def render(rep: dict) -> str:
    f, v = rep["file"], rep["verdict"]
    lines = [
        "# PE 정적 분석 보고서",
        f"- 파일: {code(f['name'])} ({f['size']:,} 바이트" + (f", {f['pe_kind']}" if f.get("pe_kind") else "") + ")",
        f"- SHA-256: {f['sha256']}",
        f"- 엔진: {rep['engine']['name']} {rep['engine']['version']}, 모델 {rep['engine']['model_variant']}",
        "", "## 판정",
    ]
    if v["score"] is None:
        lines.append(f"**{v['label']}**: {v['reason']}" + (f" ({code(v['detail'])})" if v.get("detail") else ""))
    else:
        t = v["thresholds"]
        lines.append(f"**{v['label']}** (악성 점수 {v['score']:.3f}; {t['malicious_at_or_above']:.3f} 이상이면 악성 의심, "
                     f"{t['benign_at_or_below']:.3f} 이하면 정상 추정)")
        if v.get("warning"):
            lines.append(f"- 주의: {code(v['warning'])}")
        r = rep["reasoning"]
        lines += ["", "## 모델이 본 근거 (TreeSHAP, 로그 오즈)", "악성 쪽으로 민 특징:"]
        lines += [f"- {i['contribution']:+.2f}  {i['label']}" + (f" = {_fmt(i['value'])}" if i["value"] is not None else "")
                  for i in r["toward_malicious"]] or ["- 없음"]
        lines.append("정상 쪽으로 민 특징:")
        lines += [f"- {i['contribution']:+.2f}  {i['label']}" + (f" = {_fmt(i['value'])}" if i["value"] is not None else "")
                  for i in r["toward_benign"]] or ["- 없음"]
        lines.append("묶음별 합계: " + ", ".join(f"{GROUP_LABELS[g]} {c:+.2f}" for g, c in r["by_group"].items()))
        c = rep["explanation_check"]
        lines += ["", "## 설명 점검"]
        if "score_before" in c:
            lines += [
                f"**{c['status']}**",
                f"- 판정 쪽 상위 특징 {c['k']}개를 {c['replaced_with']}으로 바꾸면 점수 {c['score_before']:.3f} -> {c['score_after_top']:.3f}",
                f"- 무작위 특징 {c['k']}개를 바꾸면({c['repeats']}회 평균) {c['score_before']:.3f} -> {c['score_after_random_mean']:.3f}",
                f"- 무작위가 상위 특징만큼 점수를 움직인 비율: {c['random_ge_top_frac']:.0%}",
            ]
        else:
            lines.append(f"{c['status']}: {c['reason']}")
    lines += ["", "## 파일에서 확인되는 행위 증거"]
    def short(s: dict) -> str:
        if s.get("function"):
            return code(s["function"])
        if s.get("value"):
            return code(defang_schemes(s["value"][:60]))
        return s.get("text", "")   # evidence.py 가 만든 문장. 안의 이름은 이미 감싸져 있다

    weak = [b for b in rep["behaviors"] if b["strength"] == "약함"]
    for b in rep["behaviors"]:
        if b["strength"] == "약함":
            continue
        techs = ", ".join(f"{t['id']} {t['name']}" for t in b["techniques"])
        lines.append(f"- [{b['strength']}] {b['label']} ({techs})")
        for s in b["support"][:6]:
            if s["type"] == "import":
                lines.append(f"    - 임포트 {code(s['dll'] + '!' + s['function'])}")
            elif s["type"] == "string":
                lines.append(f"    - 문자열 (오프셋 {s['offset']}, {s['occurrences']}곳): "
                             f"{code(defang_schemes(s['value'][:100]))}")
            else:
                lines.append(f"    - {s['text']}")
        if b["caution"]:
            lines.append(f"    - 주의: {b['caution']}")
    if weak:
        lines.append("- [약함] 단독으로는 의미가 작은 단서: " + "; ".join(
            f"{b['label']}({', '.join(short(s) for s in b['support'][:2])})" for b in weak))
    if not rep["behaviors"]:
        lines.append("- 표에 해당하는 증거 없음")
    else:
        lines.append("- 위 항목은 그 기능을 가졌다는 뜻이다. 정상 프로그램에도 나타난다.")
    lines += ["", "## 구조 이상"]
    lines += [f"- {a['text']}" for a in rep["anomalies"]] or ["- 없음"]
    lines += ["", "## IoC 후보"]
    lines += [f"- [{i['status']}] {i['kind']} {code(defang(i['kind'], i['value'][:120]))} (오프셋 {i['offset']}, {i['note']})"
              for i in rep["iocs"]] or ["- 없음"]
    lines += ["", "## 한계"] + [f"- {x}" for x in rep["limits"]]
    return "\n".join(lines) + "\n"
