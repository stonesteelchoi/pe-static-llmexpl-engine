# 참고 논문

이 엔진을 설계할 때 참고한 논문 두 편입니다. 무엇을 가져오고 무엇을 가져오지 않았는지는
[저장소 README](../README.md#논문-두-편에서-가져온-것과-가져오지-않은-것)에 있습니다.

파일 이름은 찾기 쉽게 바꿨습니다. 내용은 고치지 않았습니다.

| 파일 | 논문 | 이 저장소에 PDF 가 있는가 |
|---|---|---|
| [`01_VIMAR_vision-language-malware-analysis_2026.pdf`](01_VIMAR_vision-language-malware-analysis_2026.pdf) | VIMAR | 있음 (CC BY 4.0) |
| `02_LCC-LLM_code-centric-llm-malware-attribution_2026.pdf` | LCC-LLM | 없음. 아래 링크에서 받으세요 |

## 01. VIMAR

- **제목:** VIMAR: vision-language informed malware analysis and reasoning model
- **저자:** Shiting Xu
- **출처:** *Cybersecurity* 9:49 (2026), <https://doi.org/10.1186/s42400-025-00481-3>
- **원래 파일 이름:** `s42400-025-00481-3.pdf`
- **라이선스:** [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/).
  저작권은 저자에게 있습니다. 이 저장소에 실은 것은 학술지가 배포한 PDF 그대로이고, 파일 이름만 바꿨습니다.
- **한 줄 요약:** 악성코드 바이트를 그림으로 바꿔 시각-언어 모델(SmolVLM2)에 넣고, 악성코드 군 분류와
  설명 생성을 함께 학습시킨 연구입니다.

## 02. LCC-LLM

- **제목:** LCC-LLM: Leveraging Code-Centric Large Language Models for Malware Attribution
- **저자:** Christopher G. Pedraza Pohlenz, Hassan Jalil Hadi, Ali Hassan, Ali Shoker
- **출처:** arXiv:2605.05807v1 (2026), <https://arxiv.org/abs/2605.05807v1>
- **원래 파일 이름:** `2605.05807v1.pdf`
- **라이선스:** [arXiv 비독점 배포 라이선스 1.0](http://arxiv.org/licenses/nonexclusive-distrib/1.0/).
  arXiv 가 배포할 권리만 받은 것이고, 다른 사람이 다시 배포할 권리는 주어지지 않습니다. 그래서
  **PDF 를 이 저장소에 올리지 않았습니다.** 위 arXiv 링크에서 받아 이 폴더에 위 표의 이름으로 두면 됩니다
  (`.gitignore` 가 올라가지 않게 막습니다).
- **한 줄 요약:** PE 악성코드를 디컴파일한 코드와 검색(RAG), 검증 단계(Chain-of-Verification)를 묶어
  LLM 이 분석 보고서를 쓰게 한 연구입니다. 지표마다 verified / valid-unverified / invalid 라벨을 붙입니다.

## 이 폴더의 라이선스

저장소의 MIT 라이선스는 코드에만 적용됩니다. 이 폴더의 논문은 각 논문의 라이선스를 따릅니다.
