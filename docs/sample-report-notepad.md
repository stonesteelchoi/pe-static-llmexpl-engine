# PE 정적 분석 보고서
- 파일: `notepad.exe` (360,448 바이트, PE32+)
- SHA-256: 2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f
- 엔진: pe-static-engine 0.1.0, 모델 robust

## 판정
**정상 추정** (악성 점수 0.003; 0.745 이상이면 악성 의심, 0.014 이하면 정상 추정)

## 모델이 본 근거 (TreeSHAP, 로그 오즈)
악성 쪽으로 민 특징:
- +0.29  문자열 평균 길이 = 12
- +0.18  섹션 최소 엔트로피 = 0.0159
- +0.16  실행 섹션 수 = 2
- +0.16  URL 수 = 3
- +0.16  오버레이 엔트로피 = 0
- +0.15  오버레이 크기 = 0
- +0.14  리소스 섹션 최대 엔트로피 = 6.97
- +0.12  파일 경로 수 = 0
정상 쪽으로 민 특징:
- -2.74  바이트 값 분포 (묶음 합계)
- -1.56  api-ms 계열 DLL 수 = 47
- -1.38  임포트 함수 조합(해시) (묶음 합계)
- -0.65  구간별 엔트로피 분포 (묶음 합계)
- -0.50  쓰기+실행 섹션 수 = 0
- -0.43  재배치 제거됨 = 0
- -0.36  진입점 섹션이 쓰기 가능 = 0
- -0.23  긴 base64 모양 문자열 수 = 0
묶음별 합계: 바이트 값 분포 -2.74, 임포트 -1.67, 임포트 함수 조합(해시) -1.38, 파일·헤더 일반 -0.85, 구간별 엔트로피 분포 -0.65, 문자열 -0.17, 섹션 구조 -0.06

## 설명 점검
**설명이 점수 변화를 뒷받침함**
- 판정 쪽 상위 특징 10개를 악성 중앙값으로 바꾸면 점수 0.003 -> 0.890
- 무작위 특징 10개를 바꾸면(20회 평균) 0.003 -> 0.003
- 무작위가 상위 특징만큼 점수를 움직인 비율: 0%

## 파일에서 확인되는 행위 증거
- [보통] 레지스트리 조회 (T1012 Query Registry)
    - 임포트 `api-ms-win-core-registry-l1-1-0.dll!RegQueryValueExW`
    - 임포트 `api-ms-win-core-registry-l1-1-0.dll!RegEnumValueW`
    - 임포트 `api-ms-win-core-registry-l1-1-0.dll!RegOpenKeyExW`
    - 주의: 정상 프로그램에도 매우 흔하다.
- [보통] 레지스트리 수정 (T1112 Modify Registry)
    - 임포트 `api-ms-win-core-registry-l1-1-0.dll!RegSetValueExW`
    - 임포트 `api-ms-win-core-registry-l1-1-0.dll!RegCreateKeyExW`
- [약함] 단독으로는 의미가 작은 단서: 창 목록 조회(`GetForegroundWindow`, `GetWindowTextW`); 디버거 탐지·회피(`IsDebuggerPresent`, `OutputDebugStringW`); 클립보드 접근(`OpenClipboard`); 실행 중 API 동적 로딩(`GetProcAddress`); 권한 토큰 조작(`OpenProcessToken`); 다른 프로그램 실행(`CreateProcessW`); 파일·폴더 탐색(`FindFirstFileW`)
- 위 항목은 그 기능을 가졌다는 뜻이다. 정상 프로그램에도 나타난다.

## 구조 이상
- 없음

## IoC 후보
- [valid-unverified] url `hxxps://go[.]microsoft[.]com/fwlink/?LinkId=834783` (오프셋 176432, 서명·스키마 때문에 정상 파일에도 흔한 호스트)
- [valid-unverified] url `hxxps://go[.]microsoft[.]com/fwlink/p/?linkid=838060` (오프셋 178352, 서명·스키마 때문에 정상 파일에도 흔한 호스트)
- [valid-unverified] url `hxxp://schemas[.]microsoft[.]com/SMI/2016/WindowsSettings` (오프셋 232310, 서명·스키마 때문에 정상 파일에도 흔한 호스트)
- [valid-unverified] ipv4 `5[.]1[.]0[.]0` (오프셋 231569, 버전 번호일 가능성이 큼)
- [valid-unverified] ipv4 `6[.]0[.]0[.]0` (오프셋 231808, 버전 번호일 가능성이 큼)

## 한계
- 정적 분석만 한다. 실행 중에 풀리는 코드나 내려받는 내용은 보지 못한다.
- 행위 증거는 그 기능을 가졌다는 뜻이지 악의가 있다는 뜻이 아니다.
- IoC의 verified 는 파일 안에 있고 형식이 유효하다는 뜻이다. 외부 조회는 하지 않는다.
- 점수는 학습 데이터셋의 분포에 맞춰져 있다. 다른 출처의 파일에서는 문턱이 맞지 않을 수 있다.
