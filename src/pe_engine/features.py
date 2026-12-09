"""PE 파일 바이트 -> 이름 있는 정적 특징 벡터.

파일을 실행하지 않는다. 바이트를 읽고 PE 구조를 해석할 뿐이다.
특징 이름의 접두어가 묶음(그룹)이다.

    gen.   파일·헤더 일반          sec.   섹션 구조·엔트로피
    imp.   임포트(행위 묶음·DLL)   str.   문자열 통계·패턴
    env.   빌드 환경·서명 단서     imph.  임포트 함수 조합(해시)
    byte.  바이트 값 분포          bent.  구간별 엔트로피 분포

env. 묶음(타임스탬프, 링커 버전, 64비트 여부, 서명 등)은 "코드가 무엇을 하는가"가
아니라 "언제·무엇으로 빌드했는가"를 말한다. 이 데이터셋에서는 그것만으로 정상/악성이
상당 부분 갈리므로(메타데이터 단독 AUROC 약 0.95), 기본 모델은 이 묶음을 빼고 학습한다.
"""
from __future__ import annotations

import bisect
import itertools
import re
import zlib
from dataclasses import dataclass, field

import numpy as np
import pefile

from .knowledge import (
    API_BEHAVIORS, API_RULES, COUNT_PATTERNS, IOC_PATTERNS, KNOWN_DLLS, PACKER_SECTIONS,
    STANDARD_SECTIONS, STRING_BEHAVIORS, STRING_RULES, norm_api,
)

MAX_ANALYZE = 32 * 1024 * 1024   # 문자열·엔트로피 창 분석 상한(바이트)
CHUNK = 8 * 1024 * 1024          # 1024의 배수
HASH_DIM = 256
MAX_KEEP = 2000                  # 패턴별로 보관할 일치 항목 수 상한
DOS_STUB = b"This program cannot be run in DOS mode"

_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

_SCN_CODE, _SCN_EXEC, _SCN_WRITE = 0x20, 0x20000000, 0x80000000
_DIR_EXPORT, _DIR_IMPORT, _DIR_RESOURCE, _DIR_SECURITY, _DIR_RELOC = 0, 1, 2, 4, 5
_DIR_DEBUG, _DIR_TLS, _DIR_LOADCFG, _DIR_DELAY, _DIR_COM = 6, 9, 10, 13, 14

GEN = [
    "pe_ok", "file_size", "size_of_image", "size_of_headers", "image_to_file_ratio",
    "file_entropy", "overlay_size", "overlay_ratio", "overlay_entropy", "n_sections",
    "n_data_dirs", "n_exports", "is_dll", "is_dotnet", "has_debug", "has_tls", "has_resources",
    "has_reloc", "has_delay_imports", "has_load_config", "has_rich_header", "checksum_zero",
    "relocs_stripped", "entry_in_last_section", "entry_outside_sections",
    "entry_section_writable", "entry_section_not_exec",
]
SEC = [
    "n_exec", "n_write", "n_rwx", "n_zero_raw", "n_empty_name", "n_nonstandard_name",
    "n_packer_name", "n_truncated", "exec_raw_bytes", "exec_frac", "exec_entropy_max",
    "exec_entropy_mean", "data_raw_bytes", "data_entropy_max", "rsrc_raw_bytes", "rsrc_frac",
    "rsrc_entropy_max", "entropy_max", "entropy_min", "entropy_mean", "n_high_entropy",
    "high_entropy_frac", "vratio_max", "entry_entropy", "entry_raw_bytes", "entry_index_frac",
    "has_text", "has_rdata", "has_data", "has_rsrc", "has_reloc",
]
IMP = (
    ["n_dlls", "n_funcs", "n_ordinal", "ordinal_frac", "n_api_ms", "n_suspicious"]
    + [f"b.{b}" for b in API_BEHAVIORS]
    + [f"dll.{d}" for d in KNOWN_DLLS]
)
STR = (
    ["n_strings", "mean_len", "max_len", "printable_frac", "n_wide", "n_url", "n_ipv4",
     "n_email", "n_onion", "n_registry", "n_path", "n_b64", "n_useragent", "embedded_pe"]
    + [f"b.{b}" for b in STRING_BEHAVIORS]
)
ENV = [
    "timestamp_year", "timestamp_zero", "linker_major", "linker_minor", "os_major", "os_minor",
    "subsys_major", "subsys_minor", "image_major", "subsystem_gui", "subsystem_console",
    "subsystem_native", "is_pe32plus", "machine_x86", "machine_x64", "machine_arm",
    "dll_dynamic_base", "dll_nx_compat", "dll_no_seh", "dll_guard_cf", "dll_high_entropy_va",
    "dll_ts_aware", "dll_appcontainer", "dll_force_integrity", "large_address_aware",
    "signed", "cert_size",
]

FEATURE_NAMES: list[str] = (
    [f"gen.{n}" for n in GEN] + [f"sec.{n}" for n in SEC] + [f"imp.{n}" for n in IMP]
    + [f"str.{n}" for n in STR] + [f"env.{n}" for n in ENV]
    + [f"imph.{i:03d}" for i in range(HASH_DIM)]
    + [f"byte.hist_{i:02x}" for i in range(256)]
    + [f"bent.e{e:02d}_n{b:02d}" for e in range(16) for b in range(16)]
)
N_NAMED = len(GEN) + len(SEC) + len(IMP) + len(STR) + len(ENV)
N_FEATURES = len(FEATURE_NAMES)
_INDEX = {n: i for i, n in enumerate(FEATURE_NAMES)}
assert len(_INDEX) == N_FEATURES, "특징 이름이 겹친다"


@dataclass
class Analysis:
    """파일 하나의 정적 분석 결과. vector 만 학습에 쓰고 나머지는 보고서 근거로 쓴다."""
    size: int
    pe_ok: bool = False
    error: str = ""
    vector: np.ndarray = field(default_factory=lambda: np.zeros(N_FEATURES, dtype=np.float32))
    imports: list[tuple[str, str]] = field(default_factory=list)       # (dll, 함수)
    sections: list[dict] = field(default_factory=list)
    info: dict = field(default_factory=dict)
    matches: dict[str, list[tuple[str, int]]] = field(default_factory=dict)  # 종류 -> [(값, 파일 오프셋)]
    behavior_strings: dict[str, list[tuple[str, int, int]]] = field(default_factory=dict)  # 행위 -> [(값, 오프셋, 가중치)]


def _entropy(counts: np.ndarray) -> float:
    total = int(counts.sum())
    if total == 0:
        return 0.0
    p = counts[counts > 0] / total
    return float(-(p * np.log2(p)).sum())


def _hist(arr: np.ndarray) -> np.ndarray:
    hist = np.zeros(256, dtype=np.int64)
    for i in range(0, len(arr), CHUNK):
        hist += np.bincount(arr[i:i + CHUNK], minlength=256)
    return hist


def _byte_entropy_hist(arr: np.ndarray) -> np.ndarray:
    """EMBER 방식: 2048바이트 창(1024 간격)마다 상위 4비트 분포의 엔트로피를 재서
    (엔트로피 구간 16) x (상위 4비트 값 16) 표에 누적한다."""
    a = arr[:MAX_ANALYZE]
    out = np.zeros((16, 16), dtype=np.float64)
    n = len(a)
    if n == 0:
        return out
    step = 1024
    nblocks = (n + step - 1) // step
    counts = np.zeros((nblocks, 16), dtype=np.int64)
    for i in range(0, n, CHUNK):
        seg = a[i:i + CHUNK]
        nb = (len(seg) + step - 1) // step
        idx = (np.arange(len(seg), dtype=np.int64) // step) * 16 + (seg >> 4)
        counts[i // step:i // step + nb] = np.bincount(idx, minlength=nb * 16).reshape(nb, 16)
    win = counts if nblocks == 1 else counts[:-1] + counts[1:]
    tot = np.maximum(win.sum(axis=1, keepdims=True), 1)
    p = win / tot
    with np.errstate(divide="ignore", invalid="ignore"):
        h = -np.where(p > 0, p * np.log2(p), 0.0).sum(axis=1) * 2.0   # 0..8
    hb = np.minimum((h * 2).astype(np.int64), 15)
    np.add.at(out, hb, win)
    return out


def _collect_strings(view: bytes) -> tuple[str, list[int], list[int], list[int], int, int]:
    """ASCII·UTF-16LE 문자열을 줄바꿈으로 이어 붙인 묶음과, 위치 역산용 배열을 돌려준다."""
    offs: list[int] = []
    steps: list[int] = []
    texts: list[str] = []
    for m in _ASCII_RE.finditer(view):
        offs.append(m.start()); steps.append(1); texts.append(m.group().decode("ascii"))
    n_ascii = len(texts)
    for m in _WIDE_RE.finditer(view):
        offs.append(m.start()); steps.append(2); texts.append(m.group().decode("utf-16le"))
    starts = list(itertools.accumulate((len(t) + 1 for t in texts), initial=0))[:-1]
    return "\n".join(texts), starts, offs, steps, n_ascii, len(texts) - n_ascii


def analyze(data: bytes) -> Analysis:
    """바이트 -> Analysis. 예외를 던지지 않고 error 에 적는다(PE가 아니어도 벡터는 만든다)."""
    an = Analysis(size=len(data))
    f: dict[str, float] = {}
    size = len(data)
    arr = np.frombuffer(data, dtype=np.uint8)

    # ---- 바이트 분포 (PE 여부와 무관)
    hist = _hist(arr)
    f["gen.file_size"] = size
    f["gen.file_entropy"] = _entropy(hist)
    bent = _byte_entropy_hist(arr)
    vec = an.vector
    base = N_NAMED + HASH_DIM
    if size:
        vec[base:base + 256] = hist / size
        vec[base + 256:base + 512] = (bent / max(bent.sum(), 1)).ravel()

    # ---- 문자열
    view = data if size <= MAX_ANALYZE else data[:MAX_ANALYZE]
    blob, starts, offs, steps, n_ascii, n_wide = _collect_strings(view)

    def file_offset(pos: int) -> int:
        i = bisect.bisect_right(starts, pos) - 1
        return offs[i] + (pos - starts[i]) * steps[i]

    n_str = n_ascii + n_wide
    f["str.n_strings"] = n_str
    f["str.n_wide"] = n_wide
    if n_str:
        total_chars = len(blob) - (n_str - 1)
        lens = np.diff(np.asarray(starts + [len(blob) + 1])) - 1
        f["str.mean_len"] = total_chars / n_str
        f["str.max_len"] = int(lens.max())
        f["str.printable_frac"] = min(1.0, total_chars / max(len(view), 1))
    for kind, pat in IOC_PATTERNS.items():
        found = [(m.group(), m.start()) for m in pat.finditer(blob)]
        f[f"str.n_{kind}"] = len(found)
        an.matches[kind] = [(v, file_offset(p)) for v, p in found[:MAX_KEEP]]
    for kind, pat in COUNT_PATTERNS.items():
        f[f"str.n_{kind}"] = sum(1 for _ in pat.finditer(blob))
    for beh, weight, pat in STRING_RULES:
        found = [(m.group(), m.start()) for m in pat.finditer(blob)]
        f[f"str.b.{beh}"] = f.get(f"str.b.{beh}", 0) + len(found)
        if found:
            an.behavior_strings.setdefault(beh, []).extend(
                (v[:200], file_offset(p), weight) for v, p in found[:50])
    f["str.embedded_pe"] = max(0, data.count(DOS_STUB, 0, MAX_ANALYZE) - 1)

    # ---- PE 구조
    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        opt = getattr(pe, "OPTIONAL_HEADER", None)
        if opt is None or getattr(pe, "FILE_HEADER", None) is None:
            raise pefile.PEFormatError("optional header 없음")
        _pe_features(pe, opt, arr, size, f, an)
        an.pe_ok = True
        f["gen.pe_ok"] = 1
    except pefile.PEFormatError as exc:
        an.error = f"PE 형식 아님: {exc}"
    except Exception as exc:  # noqa: BLE001 - 손상 파일은 어떤 예외든 낼 수 있다
        an.error = f"PE 해석 중 오류: {type(exc).__name__}: {exc}"
    finally:
        if pe is not None:
            pe.close()

    for name, value in f.items():
        vec[_INDEX[name]] = value
    np.nan_to_num(vec, copy=False, nan=0.0, posinf=3.0e38, neginf=-3.0e38)
    return an


def _pe_features(pe: pefile.PE, opt, arr: np.ndarray, size: int, f: dict, an: Analysis) -> None:
    fh = pe.FILE_HEADER
    dirs = list(getattr(opt, "DATA_DIRECTORY", []) or [])

    def dir_size(i: int) -> int:
        return int(dirs[i].Size) if i < len(dirs) else 0

    def dir_rva(i: int) -> int:
        return int(dirs[i].VirtualAddress) if i < len(dirs) else 0

    ep = int(opt.AddressOfEntryPoint)
    f["gen.size_of_image"] = int(opt.SizeOfImage)
    f["gen.size_of_headers"] = int(opt.SizeOfHeaders)
    f["gen.image_to_file_ratio"] = int(opt.SizeOfImage) / max(size, 1)
    f["gen.n_data_dirs"] = int(getattr(opt, "NumberOfRvaAndSizes", len(dirs)))
    f["gen.is_dll"] = int(bool(fh.Characteristics & 0x2000))
    f["gen.relocs_stripped"] = int(bool(fh.Characteristics & 0x0001))
    f["gen.is_dotnet"] = int(dir_size(_DIR_COM) > 0)
    f["gen.has_debug"] = int(dir_size(_DIR_DEBUG) > 0)
    f["gen.has_tls"] = int(dir_size(_DIR_TLS) > 0)
    f["gen.has_resources"] = int(dir_size(_DIR_RESOURCE) > 0)
    f["gen.has_reloc"] = int(dir_size(_DIR_RELOC) > 0)
    f["gen.has_delay_imports"] = int(dir_size(_DIR_DELAY) > 0)
    f["gen.has_load_config"] = int(dir_size(_DIR_LOADCFG) > 0)
    try:   # fast_load 에서는 pefile 이 Rich 헤더를 읽지 않으므로 직접 부른다
        f["gen.has_rich_header"] = int(pe.parse_rich_header() is not None)
    except Exception:  # noqa: BLE001
        f["gen.has_rich_header"] = 0
    f["gen.checksum_zero"] = int(int(opt.CheckSum) == 0)

    # ---- 빌드 환경·서명 단서 (env.)
    ts = int(fh.TimeDateStamp)
    f["env.timestamp_year"] = 1970 + ts / 31556952 if ts else 0
    f["env.timestamp_zero"] = int(ts == 0)
    f["env.linker_major"] = int(opt.MajorLinkerVersion)
    f["env.linker_minor"] = int(opt.MinorLinkerVersion)
    f["env.os_major"] = int(opt.MajorOperatingSystemVersion)
    f["env.os_minor"] = int(opt.MinorOperatingSystemVersion)
    f["env.subsys_major"] = int(opt.MajorSubsystemVersion)
    f["env.subsys_minor"] = int(opt.MinorSubsystemVersion)
    f["env.image_major"] = int(opt.MajorImageVersion)
    sub = int(opt.Subsystem)
    f["env.subsystem_gui"] = int(sub == 2)
    f["env.subsystem_console"] = int(sub == 3)
    f["env.subsystem_native"] = int(sub == 1)
    f["env.is_pe32plus"] = int(int(opt.Magic) == 0x20B)
    machine = int(fh.Machine)
    f["env.machine_x86"] = int(machine == 0x014C)
    f["env.machine_x64"] = int(machine == 0x8664)
    f["env.machine_arm"] = int(machine in (0x01C0, 0x01C4, 0xAA64))
    dc = int(opt.DllCharacteristics)
    for name, bit in (("dynamic_base", 0x40), ("nx_compat", 0x100), ("no_seh", 0x400),
                      ("guard_cf", 0x4000), ("high_entropy_va", 0x20), ("ts_aware", 0x8000),
                      ("appcontainer", 0x1000), ("force_integrity", 0x80)):
        f[f"env.dll_{name}"] = int(bool(dc & bit))
    f["env.large_address_aware"] = int(bool(fh.Characteristics & 0x0020))
    cert = dir_size(_DIR_SECURITY)
    f["env.signed"] = int(cert > 0)
    f["env.cert_size"] = cert

    # ---- 섹션
    rsrc_rva = dir_rva(_DIR_RESOURCE)
    secs: list[dict] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        raw_off, raw_size = int(s.PointerToRawData), int(s.SizeOfRawData)
        vaddr, vsize = int(s.VirtualAddress), int(s.Misc_VirtualSize)
        ch = int(s.Characteristics)
        end = min(raw_off + raw_size, size)
        chunk = arr[raw_off:end] if 0 <= raw_off < size else arr[:0]
        span = max(vsize, raw_size)
        secs.append({
            "name": name, "raw_offset": raw_off, "raw_size": raw_size, "vaddr": vaddr,
            "vsize": vsize, "entropy": _entropy(_hist(chunk)) if len(chunk) else 0.0,
            "exec": bool(ch & (_SCN_EXEC | _SCN_CODE)), "write": bool(ch & _SCN_WRITE),
            "rsrc": name.lower().startswith(".rsrc") or (rsrc_rva and vaddr <= rsrc_rva < vaddr + span),
            "truncated": raw_size > 0 and raw_off + raw_size > size,
            "has_ep": span > 0 and vaddr <= ep < vaddr + span,
        })
    an.sections = secs
    n = len(secs)
    f["gen.n_sections"] = n
    ex = [s for s in secs if s["exec"]]
    rs = [s for s in secs if s["rsrc"]]
    da = [s for s in secs if not s["exec"] and not s["rsrc"]]
    names = [s["name"].lower() for s in secs]
    f["sec.n_exec"] = len(ex)
    f["sec.n_write"] = sum(s["write"] for s in secs)
    f["sec.n_rwx"] = sum(s["write"] and s["exec"] for s in secs)
    f["sec.n_zero_raw"] = sum(s["raw_size"] == 0 for s in secs)
    f["sec.n_empty_name"] = sum(nm == "" for nm in names)
    f["sec.n_nonstandard_name"] = sum(nm not in STANDARD_SECTIONS for nm in names)
    f["sec.n_packer_name"] = sum(nm in PACKER_SECTIONS for nm in names)
    f["sec.n_truncated"] = sum(s["truncated"] for s in secs)
    f["sec.exec_raw_bytes"] = sum(s["raw_size"] for s in ex)
    f["sec.exec_frac"] = f["sec.exec_raw_bytes"] / max(size, 1)
    f["sec.exec_entropy_max"] = max((s["entropy"] for s in ex), default=0.0)
    f["sec.exec_entropy_mean"] = float(np.mean([s["entropy"] for s in ex])) if ex else 0.0
    f["sec.data_raw_bytes"] = sum(s["raw_size"] for s in da)
    f["sec.data_entropy_max"] = max((s["entropy"] for s in da), default=0.0)
    f["sec.rsrc_raw_bytes"] = sum(s["raw_size"] for s in rs)
    f["sec.rsrc_frac"] = f["sec.rsrc_raw_bytes"] / max(size, 1)
    f["sec.rsrc_entropy_max"] = max((s["entropy"] for s in rs), default=0.0)
    ents = [s["entropy"] for s in secs if s["raw_size"] > 0]
    f["sec.entropy_max"] = max(ents, default=0.0)
    f["sec.entropy_min"] = min(ents, default=0.0)
    f["sec.entropy_mean"] = float(np.mean(ents)) if ents else 0.0
    high = [s for s in secs if s["entropy"] > 7.0 and s["raw_size"] > 0]
    f["sec.n_high_entropy"] = len(high)
    f["sec.high_entropy_frac"] = min(1.0, sum(s["raw_size"] for s in high) / max(size, 1))
    f["sec.vratio_max"] = min(1.0e4, max((s["vsize"] / s["raw_size"] for s in secs if s["raw_size"] > 0), default=0.0))
    for nm in ("text", "rdata", "data", "rsrc", "reloc"):
        f[f"sec.has_{nm}"] = int(f".{nm}" in names)
    ep_idx = next((i for i, s in enumerate(secs) if s["has_ep"]), -1)
    f["gen.entry_outside_sections"] = int(ep_idx < 0 and ep != 0)
    if ep_idx >= 0:
        es = secs[ep_idx]
        f["gen.entry_in_last_section"] = int(n > 1 and ep_idx == n - 1)
        f["gen.entry_section_writable"] = int(es["write"])
        f["gen.entry_section_not_exec"] = int(not es["exec"])
        f["sec.entry_entropy"] = es["entropy"]
        f["sec.entry_raw_bytes"] = es["raw_size"]
        f["sec.entry_index_frac"] = ep_idx / max(n - 1, 1)

    # ---- 오버레이
    ov = pe.get_overlay_data_start_offset()
    ov_size = size - ov if ov is not None and 0 < ov < size else 0
    f["gen.overlay_size"] = ov_size
    f["gen.overlay_ratio"] = ov_size / max(size, 1)
    f["gen.overlay_entropy"] = _entropy(_hist(arr[ov:ov + CHUNK])) if ov_size else 0.0

    # ---- 임포트·익스포트
    try:
        pe.parse_data_directories(directories=[_DIR_IMPORT, _DIR_EXPORT])
    except Exception as exc:  # noqa: BLE001
        an.error = f"임포트 표 해석 실패: {type(exc).__name__}"
    imports: list[tuple[str, str]] = []
    n_ord = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []:
        dll = (entry.dll or b"").decode("latin-1").lower()
        for imp in entry.imports:
            if imp.name:
                imports.append((dll, imp.name.decode("latin-1")))
            else:
                n_ord += 1
                imports.append((dll, f"ord{imp.ordinal}"))
    an.imports = imports
    dlls = {d for d, _ in imports}
    stems = {d.rsplit(".", 1)[0] for d in dlls}
    f["imp.n_dlls"] = len(dlls)
    f["imp.n_funcs"] = len(imports)
    f["imp.n_ordinal"] = n_ord
    f["imp.ordinal_frac"] = n_ord / max(len(imports), 1)
    f["imp.n_api_ms"] = sum(d.startswith(("api-ms-", "ext-ms-")) for d in dlls)
    for d in KNOWN_DLLS:
        f[f"imp.dll.{d}"] = int(d in stems)
    hit: dict[str, set[str]] = {}
    hashed = np.zeros(HASH_DIM, dtype=np.float32)
    for dll, func in imports:
        key = norm_api(func)
        rule = API_RULES.get(key)
        if rule:
            hit.setdefault(rule[0], set()).add(key)
        stem = dll.rsplit(".", 1)[0]
        hashed[zlib.crc32(f"{stem}:{func.lower()}".encode("latin-1", "replace")) % HASH_DIM] += 1
    for b in API_BEHAVIORS:
        f[f"imp.b.{b}"] = len(hit.get(b, ()))
    f["imp.n_suspicious"] = sum(len(v) for v in hit.values())
    an.vector[N_NAMED:N_NAMED + HASH_DIM] = hashed
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    f["gen.n_exports"] = len(exp.symbols) if exp is not None else 0

    an.info = {
        "pe_kind": "PE32+" if f["env.is_pe32plus"] else "PE32", "machine": f"0x{machine:04x}",
        "entry_point_rva": ep, "entry_section": secs[ep_idx]["name"] if ep_idx >= 0 else None,
        "timestamp": ts, "n_imports": len(imports), "n_import_dlls": len(dlls),
        "overlay_offset": ov if ov_size else None, "overlay_size": ov_size,
        "certificate_bytes": cert, "is_dotnet": bool(f["gen.is_dotnet"]),
    }


def group_of(name: str) -> str:
    return name.split(".", 1)[0]
