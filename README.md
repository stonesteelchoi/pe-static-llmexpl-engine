# pe-static-engine

Windows 실행 파일(PE)을 **실행하지 않고** 읽어서 정상/악성을 가르고, 왜 그렇게 봤는지를
근거와 함께 내놓는 작은 엔진입니다.

![사용 예시](docs/usage.gif)

위 그림은 화면을 찍은 것이 아니라, 세 명령을 실제로 실행해 받은 출력을 터미널 모양으로 그린
것입니다([`tools/record_usage.py`](tools/record_usage.py)). 출력 글자는 그대로이고 타자 속도와
멈춤 시간만 정했습니다.

## 무엇을 하는가

| 층 | 내용 |
|---|---|
| 판정 | 정적 특징 943개 + LightGBM. 결과는 `악성 의심` / `불확실` / `정상 추정` / `판정 불가` 넷 중 하나 |
| 설명 | TreeSHAP 기여도와, 그 설명이 실제로 점수를 움직이는지 보는 점검 |
| 증거 | 임포트·문자열·구조에서 직접 확인되는 행위를 MITRE ATT&CK 기법에 연결. IoC 후보에 검증 라벨 |

보고서 예시는 [`docs/sample-report-notepad.md`](docs/sample-report-notepad.md)에 있습니다
(Windows 메모장을 분석한 실제 출력).

## 빠른 시작

Python 3.11 이상이 필요합니다. GPU는 쓰지 않습니다.

### 1. 설치

```powershell
python -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### 2. 모델 준비

**학습된 모델은 이 저장소에 없습니다.** 학습에 쓴 데이터셋에서 나온 체크포인트는 공개하지 않는
방침이라 `models/` 는 `.gitignore` 대상입니다. 아래처럼 직접 가진 데이터로 학습합니다.

준비물은 두 가지입니다.

- **표본 폴더**: 파일 이름이 곧 `sample_id` 인 PE 파일들
- **분할 목록 CSV**: 아래 네 열이 있는 파일(다른 열은 무시)

| 열 | 뜻 |
|---|---|
| `sample_id` | 표본 폴더 안의 파일 이름 |
| `label` | `0` 정상, `1` 악성 |
| `group` | 같은 값끼리는 train/val 에 섞이지 않게 묶는 기준(예: imphash) |
| `split` | `train` 또는 `val` |

특징 추출(표본 2만 개에 약 3분, 작업자 16개 기준):

```powershell
.\.venv\Scripts\python.exe -m pe_engine extract --manifest <분할목록.csv> --samples-dir <표본폴더> --out data\features.npz --n-train 16000 --n-val 4000 --workers 16
```

학습(약 1분):

```powershell
.\.venv\Scripts\python.exe -m pe_engine train --features data\features.npz --out models\v0
```

### 3. 파일 판정

```powershell
.\.venv\Scripts\python.exe -m pe_engine scan C:\Windows\System32\notepad.exe --model models\v0
```

파일로 받으려면 `--out` (글, UTF-8)과 `--json` (구조화 보고서)을 붙입니다.

```powershell
.\.venv\Scripts\python.exe -m pe_engine scan <파일> --model models\v0 --out runs\report.md --json runs\report.json
```

## 보고서 읽는 법

| 절 | 무엇을 말하는가 |
|---|---|
| 판정 | 악성 점수(0~1)와 두 문턱. 문턱 사이는 `불확실`, PE가 아니면 점수 없이 `판정 불가` |
| 모델이 본 근거 | 점수를 악성 쪽·정상 쪽으로 민 특징과 그 크기(TreeSHAP, 로그 오즈) |
| 설명 점검 | 근거 상위 10개를 반대 부류의 중앙값으로 바꿨을 때 점수가, 무작위 10개를 바꿨을 때보다 더 움직이는가 |
| 행위 증거 | 임포트 함수·문자열로 확인되는 기능과 해당 ATT&CK 기법. 근거 위치와 강도(강함/보통/약함) 표시 |
| 구조 이상 | 쓰기+실행 섹션, 섹션 밖 진입점, 큰 오버레이 등 |
| IoC 후보 | URL·IP·메일 주소와 파일 오프셋, 검증 라벨 |

IoC 라벨의 뜻은 다음과 같습니다. 외부 조회는 하지 않습니다.

- `verified`: 파일 안에 실제로 있고 형식이 유효한 외부 지표. **악성으로 확인됐다는 뜻이 아닙니다.**
- `valid-unverified`: 형식은 유효하지만 가치가 낮거나 모호함(사설 IP, 버전 번호, 인증서 OID, 서명·스키마용 호스트)
- `invalid`: 형식 오류

행위 증거도 "그 기능을 가졌다"는 뜻이지 "악의가 있다"는 뜻이 아닙니다. 정상 프로그램에도 나옵니다.

## 명령 정리

| 명령 | 하는 일 | 주요 옵션 |
|---|---|---|
| `extract` | 분할 목록에서 표본을 뽑아 특징 행렬(`.npz`)을 만든다 | `--n-train`, `--n-val`, `--workers`, `--seed` |
| `train` | `robust`·`full` 두 모델을 학습하고 val 지표를 `meta.json` 에 적는다 | `--era-ids` (부분집합 지표용 id 목록) |
| `scan` | 파일 하나의 보고서를 낸다 | `--variant robust\|full`, `--out`, `--json` |

`robust` (기본)는 빌드 환경·출처를 드러내는 특징을 빼고 학습한 모델이고, `full` 은 전부 쓴 모델입니다.

## 구조

| 파일 | 하는 일 |
|---|---|
| `src/pe_engine/features.py` | 바이트 -> 이름 있는 특징 벡터(8개 묶음) |
| `src/pe_engine/knowledge.py` | 함수·문자열 -> 행위 -> ATT&CK 표, IoC 정규식 |
| `src/pe_engine/evidence.py` | 행위 증거, 구조 이상, IoC 검증 라벨 |
| `src/pe_engine/model.py` | 학습, 문턱, TreeSHAP, 설명 점검 |
| `src/pe_engine/dataset.py` | 분할 목록에서 표본을 뽑아 특징 행렬 만들기 |
| `src/pe_engine/report.py` | 구조화 보고서(JSON)와 글 |
| `tools/record_usage.py` | 사용 예시 GIF 만들기 |

특징 묶음은 이름의 접두어로 구분합니다: `gen.` 파일·헤더, `sec.` 섹션, `imp.` 임포트, `str.` 문자열,
`env.` 빌드 환경·서명, `imph.` 임포트 조합(해시), `byte.` 바이트 값 분포, `bent.` 구간별 엔트로피 분포.

## 논문 두 편에서 가져온 것과 가져오지 않은 것

| 논문 | 가져온 것 | 가져오지 않은 것 |
|---|---|---|
| VIMAR (Xu, *Cybersecurity* 9:49, 2026) | 판정과 근거를 나눠 내는 출력 틀. 빠른 탐지기 뒤에 설명 모델을 두는 배치(이 엔진이 앞단). 처음 보는 묶음에 대한 평가(imphash 묶음이 겹치지 않는 분할) | 시각-언어 모델 미세조정. GPT-4o가 만든 설명을 정답으로 쓰는 학습 |
| LCC-LLM (Pedraza Pohlenz 외, arXiv:2605.05807, 2026) | 결정적 정적 도구가 낸 증거에만 근거를 두는 원칙. 의심 API·문자열 -> ATT&CK 연결. 지표마다 verified / valid-unverified / invalid 라벨. 근거 강도 표시. 품질 기준에 못 미치면 틀에 맞춘 출력으로 물러나는 방식(이 엔진은 처음부터 틀만 쓴다) | 디컴파일(RetDec, Radare2), RAG, LLM 미세조정 |

판정을 LLM이 아니라 분류 모델에 맡긴 이유는 LCC-LLM 자체 결과에 있습니다. 미세조정한 모델의
악성코드 군 이름 정확 일치율이 0.0%, ATT&CK 기법 번호 F1이 0.426이었습니다. 글은 그럴듯해도
정확한 라벨은 못 맞췄다는 뜻입니다. 그래서 라벨은 판별 모델이 내고, 글은 확인된 증거로만 채웁니다.

VIMAR의 설명은 GPT-4o와 사람이 "그럴듯한가"로 채점했고, 그 설명이 모델의 실제 판단 근거인지는
재지 않았습니다. 이 엔진은 설명마다 "상위 특징을 바꾸면 점수가 무작위 특징을 바꿀 때보다 더
움직이는가"를 따로 잽니다.

## 첫 결과 (2026-12-09)

데이터는 PE Malware Machine Learning Dataset (Practical Security Analytics)이고, 연구 저장소
`pe-xai-faithfulness` 와 같은 imphash 묶음 분리 분할을 썼습니다. 표본 19,996개(train 15,996 /
val 4,000, 시드 42)로 한 번 학습한 값입니다. 시드 하나, 한 번의 실행입니다.

| 모델 | 특징 수 | val AUROC | val TPR@FPR 1% | 시대 맞춤 val AUROC | 시대 맞춤 val TPR@FPR 1% |
|---|---|---|---|---|---|
| `robust` (기본) | 910 | 0.9959 | 0.940 | 0.9904 | 0.889 |
| `full` | 943 | 0.9963 | 0.940 | 0.9900 | 0.838 |

`robust` 의 문턱(0.014 / 0.745)을 val 에 적용하면 다음과 같습니다.

| val 정답 | 정상 추정 | 불확실 | 악성 의심 |
|---|---|---|---|
| 정상 1,702개 | 1,449 | 211 | 42 |
| 악성 2,298개 | 9 | 46 | 2,243 |

문턱은 정상의 1%만 넘도록 train 교차 예측에서 잡았지만, val 에서는 정상의 2.5%(42개)가 넘었습니다.

`robust` 는 `env.` 묶음과 `gen.is_dll`, `gen.n_exports`, `gen.has_debug`, `gen.checksum_zero`,
`gen.has_rich_header`, `gen.has_load_config` 를 빼고 학습합니다. 이 목록은 첫 학습에서 `gen.is_dll` 이
가장 큰 특징으로 나온 것을 보고 한 번 고친 것입니다.

## 알아 둘 한계

- **데이터셋 편향.** 이 데이터셋은 빌드 시각·링커 버전·64비트 여부·서명 같은 메타데이터만으로
  AUROC 약 0.95가 나옵니다. 표본에서 64비트 비율은 정상 35.6% / 악성 1.0%, DLL 비율은 정상 69.1% /
  악성 8.4%, .NET 비율은 정상 35.4% / 악성 4.0%입니다. `robust` 는 그런 특징을 빼고 학습하지만
  편향이 사라지지는 않습니다. `robust` 의 중요도 62%가 바이트 값 분포에 있고, 가장 큰 특징인
  바이트 0x6a 의 빈도는 32비트 여부를 AUROC 0.92로 맞힙니다. 즉 뺀 단서의 일부를 바이트 분포에서
  다시 읽습니다. `api-ms 계열 DLL 수`, `.NET 여부`처럼 시대를 간접적으로 드러내는 특징도 남아 있습니다.
- **test 분할은 쓰지 않았습니다.** 지표는 val 에서만 쟀습니다. 문턱은 train 안의 묶음 단위 5겹 교차 예측으로 정합니다.
- **ATT&CK 표는 손으로 적었습니다.** 공식 매트릭스와 대조한 뒤에 외부 보고에 쓰세요.
- **정적 분석만 합니다.** 패킹된 파일은 "패킹됨"까지만 보이고 안의 행위는 보이지 않습니다.
- **설명 점검은 특징 공간에서 합니다.** 특징 값을 바꾼 것이지 실제 파일을 고친 것이 아닙니다.
- **32MB가 넘는 파일**은 특징 추출에서 건너뜁니다.

## 안전

- 표본 파일은 읽기 전용으로 열어 바이트만 읽습니다. 실행·복사·압축 해제를 하지 않습니다.
- 파일 내용은 다시 쓰지 않습니다. 저장하는 것은 숫자 특징과, 보고서에 인용한 짧은 문자열뿐입니다.
- 외부 서비스에 해시나 지표를 보내지 않습니다.
- `data/`, `models/`, `runs/` 는 `.gitignore` 에 있습니다. 표본, 특징 행렬, 학습된 모델은 저장소에 올리지 않습니다.

## 사용 예시 GIF 다시 만들기

학습된 모델이 `models\v0` 에 있어야 합니다.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[docs]"
```

```powershell
.\.venv\Scripts\python.exe tools\record_usage.py --model models/v0
```
