"""엔진이 쓰는 고정 지식 표.

- BEHAVIORS: 정적 증거로 볼 수 있는 행위와, 그 행위가 해당할 수 있는 MITRE ATT&CK 기법.
- API_RULES: 임포트 함수 이름 -> (행위, 가중치 1~3). 가중치는 "이 함수가 그 행위를
  얼마나 특정하는가"이지 악성 여부가 아니다.
- STRING_RULES: 문자열 패턴 -> (행위, 가중치).

주의: 이 표는 사람이 손으로 적은 것이다. ATT&CK 기법 번호와 이름은 공식 매트릭스
(https://attack.mitre.org)와 대조해 확인한 뒤에 외부 보고에 쓴다.
"""
from __future__ import annotations

import re

TECHNIQUES: dict[str, str] = {
    "T1010": "Application Window Discovery",
    "T1012": "Query Registry",
    "T1016": "System Network Configuration Discovery",
    "T1027.002": "Obfuscated Files or Information: Software Packing",
    "T1027.007": "Obfuscated Files or Information: Dynamic API Resolution",
    "T1033": "System Owner/User Discovery",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1055": "Process Injection",
    "T1055.004": "Process Injection: Asynchronous Procedure Call",
    "T1055.012": "Process Injection: Process Hollowing",
    "T1056.001": "Input Capture: Keylogging",
    "T1057": "Process Discovery",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1095": "Non-Application Layer Protocol",
    "T1105": "Ingress Tool Transfer",
    "T1106": "Native API",
    "T1112": "Modify Registry",
    "T1113": "Screen Capture",
    "T1115": "Clipboard Data",
    "T1129": "Shared Modules",
    "T1134": "Access Token Manipulation",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1573": "Encrypted Channel",
    "T1622": "Debugger Evasion",
}

# 행위 id -> (한국어 설명, 해당할 수 있는 ATT&CK 기법들, 덧붙일 주의)
BEHAVIORS: dict[str, tuple[str, tuple[str, ...], str]] = {
    "injection": ("다른 프로세스에 코드 주입", ("T1055",), ""),
    "hollowing": ("프로세스 할로잉", ("T1055.012",), ""),
    "apc": ("APC 주입", ("T1055.004",), ""),
    "antidebug": ("디버거 탐지·회피", ("T1622",), "IsDebuggerPresent 는 MSVC 런타임이 기본으로 가져오므로 단독으로는 근거가 약하다."),
    "sysinfo": ("시스템 정보 수집", ("T1082",), ""),
    "userinfo": ("사용자 계정 확인", ("T1033",), ""),
    "procdisc": ("프로세스 목록 조회", ("T1057",), ""),
    "filedisc": ("파일·폴더 탐색", ("T1083",), "정상 프로그램에도 매우 흔하다."),
    "regquery": ("레지스트리 조회", ("T1012",), "정상 프로그램에도 매우 흔하다."),
    "regmod": ("레지스트리 수정", ("T1112",), ""),
    "runkey": ("자동 실행 등록(Run 키)", ("T1547.001",), ""),
    "service": ("서비스 생성·제어", ("T1543.003",), ""),
    "keylog": ("키 입력 가로채기", ("T1056.001",), ""),
    "screen": ("화면 캡처", ("T1113",), "그리기 API는 일반 GUI 프로그램도 쓴다."),
    "clipboard": ("클립보드 접근", ("T1115",), ""),
    "crypto": ("암호화 API 사용", ("T1486", "T1573", "T1140"),
               "API만으로는 파일 암호화(랜섬웨어)·통신 암호화·복호화를 구분할 수 없다."),
    "download": ("외부에서 파일 내려받기", ("T1105",), ""),
    "http": ("HTTP 통신", ("T1071.001",), ""),
    "socket": ("소켓 통신", ("T1095",), ""),
    "exec": ("다른 프로그램 실행", ("T1106",), ""),
    "token": ("권한 토큰 조작", ("T1134",), ""),
    "dynload": ("실행 중 API 동적 로딩", ("T1129", "T1027.007"), "LoadLibrary/GetProcAddress 는 정상 프로그램에도 흔하다."),
    "packing": ("패킹·난독화", ("T1027.002",), ""),
    "netconf": ("네트워크 설정 조회", ("T1016",), ""),
    "wininfo": ("창 목록 조회", ("T1010",), ""),
    "cmdshell": ("명령 셸 실행", ("T1059.003",), ""),
    "powershell": ("PowerShell 실행", ("T1059.001",), ""),
    "recovery": ("복구 기능 무력화", ("T1490",), ""),
    "schtask": ("예약 작업 등록", ("T1053.005",), ""),
    "rundll32": ("rundll32 이용 실행", ("T1218.011",), ""),
    "wmi": ("WMI 사용", ("T1047",), ""),
    "deftamper": ("보안 도구 무력화", ("T1562.001",), ""),
}

# 임포트 함수(소문자, 끝의 A/W 제거, Zw->Nt) -> (행위, 가중치)
API_RULES: dict[str, tuple[str, int]] = {
    # 프로세스 주입
    "virtualallocex": ("injection", 3), "writeprocessmemory": ("injection", 3),
    "createremotethread": ("injection", 3), "createremotethreadex": ("injection", 3),
    "ntcreatethreadex": ("injection", 3), "rtlcreateuserthread": ("injection", 3),
    "ntwritevirtualmemory": ("injection", 3), "virtualprotectex": ("injection", 2),
    "ntallocatevirtualmemory": ("injection", 2), "openprocess": ("injection", 1),
    "ntunmapviewofsection": ("hollowing", 3), "setthreadcontext": ("hollowing", 2),
    "ntsetcontextthread": ("hollowing", 2), "ntresumethread": ("hollowing", 2),
    "getthreadcontext": ("hollowing", 1), "resumethread": ("hollowing", 1),
    "queueuserapc": ("apc", 3), "ntqueueapcthread": ("apc", 3),
    # 분석 회피
    "isdebuggerpresent": ("antidebug", 1), "checkremotedebuggerpresent": ("antidebug", 3),
    "ntqueryinformationprocess": ("antidebug", 2), "ntsetinformationthread": ("antidebug", 3),
    "outputdebugstring": ("antidebug", 1),
    # 정보 수집
    "getcomputername": ("sysinfo", 1), "getcomputernameex": ("sysinfo", 1),
    "getsysteminfo": ("sysinfo", 1), "getnativesysteminfo": ("sysinfo", 1),
    "getversionex": ("sysinfo", 1), "getvolumeinformation": ("sysinfo", 2),
    "globalmemorystatusex": ("sysinfo", 1),
    "getusername": ("userinfo", 2), "getusernameex": ("userinfo", 2),
    "createtoolhelp32snapshot": ("procdisc", 2), "process32first": ("procdisc", 2),
    "process32next": ("procdisc", 2), "enumprocesses": ("procdisc", 2),
    "ntquerysysteminformation": ("procdisc", 1),
    "findfirstfile": ("filedisc", 1), "findfirstfileex": ("filedisc", 1), "findnextfile": ("filedisc", 1),
    "getadaptersinfo": ("netconf", 2), "getadaptersaddresses": ("netconf", 2),
    "getnetworkparams": ("netconf", 1),
    "enumwindows": ("wininfo", 1), "getforegroundwindow": ("wininfo", 1),
    "findwindow": ("wininfo", 1), "getwindowtext": ("wininfo", 1),
    # 레지스트리·서비스
    "regqueryvalueex": ("regquery", 1), "regopenkeyex": ("regquery", 1),
    "regenumkeyex": ("regquery", 1), "regenumvalue": ("regquery", 1),
    "regsetvalueex": ("regmod", 2), "regcreatekeyex": ("regmod", 1),
    "regdeletevalue": ("regmod", 2), "regdeletekey": ("regmod", 2), "shsetvalue": ("regmod", 2),
    "createservice": ("service", 3), "startservice": ("service", 2),
    "changeserviceconfig": ("service", 2), "openscmanager": ("service", 1),
    "startservicectrldispatcher": ("service", 1),
    # 입력·화면
    "setwindowshookex": ("keylog", 2), "getasynckeystate": ("keylog", 2),
    "getkeyboardstate": ("keylog", 2), "registerrawinputdevices": ("keylog", 2),
    "getkeystate": ("keylog", 1), "mapvirtualkey": ("keylog", 1),
    "printwindow": ("screen", 2), "bitblt": ("screen", 1), "getdesktopwindow": ("screen", 1),
    "getclipboarddata": ("clipboard", 2), "openclipboard": ("clipboard", 1),
    "setclipboarddata": ("clipboard", 1),
    # 암호화
    "cryptencrypt": ("crypto", 2), "bcryptencrypt": ("crypto", 2), "cryptdecrypt": ("crypto", 1),
    "bcryptdecrypt": ("crypto", 1), "cryptgenkey": ("crypto", 1), "cryptimportkey": ("crypto", 1),
    "cryptacquirecontext": ("crypto", 1), "cryptstringtobinary": ("crypto", 1),
    # 네트워크
    "urldownloadtofile": ("download", 3), "urldownloadtocachefile": ("download", 3),
    "internetreadfile": ("download", 2), "internetopenurl": ("download", 2),
    "winhttpreaddata": ("download", 2),
    "internetopen": ("http", 1), "internetconnect": ("http", 1), "httpopenrequest": ("http", 1),
    "httpsendrequest": ("http", 1), "winhttpopen": ("http", 1), "winhttpconnect": ("http", 1),
    "winhttpopenrequest": ("http", 1), "winhttpsendrequest": ("http", 1),
    "wsastartup": ("socket", 1), "wsasocket": ("socket", 1), "socket": ("socket", 1),
    "connect": ("socket", 1), "send": ("socket", 1), "recv": ("socket", 1), "bind": ("socket", 1),
    "listen": ("socket", 1), "accept": ("socket", 1), "gethostbyname": ("socket", 1),
    "getaddrinfo": ("socket", 1),
    # 실행·권한
    "winexec": ("exec", 2), "createprocessasuser": ("exec", 2), "createprocesswithlogon": ("exec", 2),
    "createprocessinternal": ("exec", 2), "createprocess": ("exec", 1),
    "shellexecute": ("exec", 1), "shellexecuteex": ("exec", 1),
    "adjusttokenprivileges": ("token", 2), "duplicatetokenex": ("token", 2),
    "impersonateloggedonuser": ("token", 2), "setthreadtoken": ("token", 2),
    "openprocesstoken": ("token", 1), "lookupprivilegevalue": ("token", 1),
    "ldrloaddll": ("dynload", 2), "ldrgetprocedureaddress": ("dynload", 2),
    "loadlibrary": ("dynload", 1), "loadlibraryex": ("dynload", 1), "getprocaddress": ("dynload", 1),
}

API_BEHAVIORS: tuple[str, ...] = tuple(dict.fromkeys(b for b, _ in API_RULES.values()))


def norm_api(name: str) -> str:
    """임포트 함수 이름을 표의 키 형태로 바꾼다. 표에 없으면 소문자 이름을 그대로 돌려준다."""
    n = name.lower()
    if n.startswith("zw"):
        n = "nt" + n[2:]
    if n in API_RULES:
        return n
    if n[-1:] in ("a", "w") and n[:-1] in API_RULES:
        return n[:-1]
    return n


# 문자열 규칙: (행위, 가중치, 정규식). 문자열 묶음(blob) 전체에 한 번씩 적용한다.
STRING_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("runkey", 3, re.compile(r"(?i)software\\microsoft\\windows\\currentversion\\run(?:once)?\b")),
    ("cmdshell", 3, re.compile(r"(?i)\bcmd(?:\.exe)?[\"']?\s+/[ck]\b[^\n]{0,120}")),
    ("powershell", 4, re.compile(
        r"(?i)powershell[^\n]{0,80}(?:-enc|-nop|-w(?:indowstyle)?\s+hidden|bypass|\biex\b|downloadstring)[^\n]{0,80}")),
    ("powershell", 2, re.compile(r"(?i)\bpowershell(?:\.exe)?\b")),
    ("recovery", 5, re.compile(
        r"(?i)vssadmin[^\n]{0,40}delete\s+shadows[^\n]{0,40}|wbadmin[^\n]{0,40}delete[^\n]{0,40}"
        r"|bcdedit[^\n]{0,60}recoveryenabled[^\n]{0,20}|wmic[^\n]{0,40}shadowcopy[^\n]{0,20}delete")),
    ("schtask", 4, re.compile(r"(?i)schtasks(?:\.exe)?[^\n]{0,40}/create[^\n]{0,120}")),
    ("rundll32", 2, re.compile(r"(?i)\brundll32(?:\.exe)?\b[^\n]{0,80}")),
    ("wmi", 2, re.compile(r"(?i)winmgmts:[^\n]{0,60}|select\s+\*\s+from\s+win32_\w+|root\\cimv2")),
    ("deftamper", 4, re.compile(
        r"(?i)DisableAntiSpyware|DisableRealtimeMonitoring|DisableAntiVirus|Set-MpPreference[^\n]{0,80}"
        r"|netsh\s+(?:adv)?firewall[^\n]{0,60}(?:disable|\boff\b)")),
)

STRING_BEHAVIORS: tuple[str, ...] = tuple(dict.fromkeys(b for b, _, _ in STRING_RULES))

# IoC 후보 추출용 정규식 (문자열 묶음에 적용)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IOC_PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]{4,300}"),
    "ipv4": re.compile(rf"(?<![\w.]){_OCTET}(?:\.{_OCTET}){{3}}(?![\w.])"),
    "email": re.compile(r"\b[\w.+-]{2,64}@[A-Za-z0-9-]{2,63}(?:\.[A-Za-z0-9-]{2,63})+\b"),
    "onion": re.compile(r"\b[a-z2-7]{16,56}\.onion\b"),
    "registry": re.compile(r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\n]{3,200}|\b(?:SOFTWARE|SYSTEM)\\[\w\\ .-]{6,200}"),
    "path": re.compile(r"(?i)(?<![\w])[a-z]:\\[^\n:*?\"<>|]{3,200}|%[a-z]{3,20}%\\[^\n:*?\"<>|]{2,200}"),
}
COUNT_PATTERNS: dict[str, re.Pattern[str]] = {
    "b64": re.compile(r"[A-Za-z0-9+/]{60,}={0,2}"),
    "useragent": re.compile(r"Mozilla/\d"),
}

# 서명·매니페스트 때문에 정상 파일에도 흔히 들어 있는 호스트. "안전하다"는 뜻이 아니라
# "IoC로서 가치가 낮다"는 뜻이다.
BENIGN_HOST_SUFFIXES: tuple[str, ...] = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "live.com",
    "w3.org", "xmlsoap.org", "openxmlformats.org", "purl.org",
    "verisign.com", "symantec.com", "symcb.com", "symcd.com", "thawte.com", "geotrust.com",
    "digicert.com", "globalsign.com", "globalsign.net", "sectigo.com", "comodoca.com",
    "comodo.net", "usertrust.com", "godaddy.com", "starfieldtech.com", "entrust.net",
    "certum.pl", "letsencrypt.org", "wosign.com", "startssl.com",
)

STANDARD_SECTIONS: frozenset[str] = frozenset({
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss",
    ".crt", ".didat", ".gfids", ".00cfg", ".xdata", ".debug", ".sdata", ".orpc", ".sxdata",
    "code", "data", "bss", "init", "page", "text", ".itext", ".didata",
})
PACKER_SECTIONS: frozenset[str] = frozenset({
    "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".petite", ".mpress1", ".mpress2", ".nsp0", ".nsp1", ".nsp2", "pec1", "pec2", "pecompact",
    ".enigma1", ".enigma2", ".packed", ".rlpack", ".y0da", ".taz", ".perplex", ".spack",
    ".svkp", ".neolit", ".wwpack", ".pklstb", "fsg!", ".mew", "pebundle", ".shrink1", ".shrink2",
})
KNOWN_DLLS: tuple[str, ...] = (
    "kernel32", "user32", "advapi32", "ntdll", "gdi32", "shell32", "ole32", "oleaut32",
    "comctl32", "comdlg32", "shlwapi", "version", "winmm", "msvcrt", "msvbvm60", "mscoree",
    "ws2_32", "wsock32", "wininet", "winhttp", "urlmon", "iphlpapi", "netapi32", "dnsapi",
    "crypt32", "bcrypt", "ncrypt", "psapi", "rpcrt4", "secur32", "setupapi", "userenv",
    "wtsapi32", "imm32", "winspool", "vcruntime140", "ucrtbase", "msvcp140", "mfc42",
)
