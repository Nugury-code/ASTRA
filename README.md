<img src="assets/astra-header.svg" alt="ASTRA — Python 로그 처리·이상행위 탐지·VM 배포·대응 연계 검증" width="100%">

<p align="center">
  <a href="https://github.com/Nugury-code/ASTRA/actions/workflows/verify.yml"><img src="https://github.com/Nugury-code/ASTRA/actions/workflows/verify.yml/badge.svg" alt="탐지 코어 자동 검증"></a>
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python 3.12 이상">
  <img src="https://img.shields.io/badge/SKT_ALEPH-4_Person_Capstone-526844?style=flat-square" alt="SKT ALEPH 4인 캡스톤">
</p>

# ASTRA · 로그 기반 이상행위 탐지

서버의 접근 기록에서 이상행위를 찾아 **위험 점수·근거·이벤트**로 정리하고, 팀의 대응 기능과 연계한 프로젝트입니다. 이 저장소는 개인 담당 탐지 코드와 재현 방법을 정리한 공개본입니다.

**[포트폴리오·시연 4편](https://nugury-code.github.io/seokyeon-portfolio/#work)** · **[실행하기](#빠른-실행)** · **[검증 기록](docs/VALIDATION.md)** · **[원본·공개 범위](docs/SOURCE_SCOPE.md)**

| 개인 담당 | 팀원이 담당한 기능 |
| --- | --- |
| **Python 로그 수집·정규화, 이상탐지 규칙 구현** | 권한 회수·pfSense 대응·AI 보고서 |
| **VM 배포·실행, 대응 연계와 차단 결과 검증** | 운영 웹·서버·네트워크의 팀 구성 요소 |

AI·문서·작업 기록을 참고해 구현·검증한 프로젝트입니다. 개인 담당과 팀 구현을 구분하며, 공개본의 실행 보조 코드도 [별도로 표시](docs/SOURCE_SCOPE.md)했습니다.

## 네 가지 공격·접근 시나리오

| 시나리오 | 판정 근거 | 주요 코드 | 실제 시연 |
| --- | --- | --- | --- |
| **브루트포스** | 짧은 시간의 로그인 실패 반복 | [login_detection.py](detection/login_detection.py) | [영상](https://nugury-code.github.io/seokyeon-portfolio/assets/projects/astra/bruteforce.mp4) |
| **퇴사자 계정 접근** | 퇴사 상태·일시 이후 접근 | [advanced_detection.py](detection/advanced_detection.py) | [영상](https://nugury-code.github.io/seokyeon-portfolio/assets/projects/astra/offboarded.mp4) |
| **권한 밖 접근** | 사용자 역할에 허용되지 않은 행위 | [advanced_detection.py](detection/advanced_detection.py) | [영상](https://nugury-code.github.io/seokyeon-portfolio/assets/projects/astra/unauthorized.mp4) |
| **SQL Injection** | 로그인 입력·기록의 인젝션 패턴 | [login_detection.py](detection/login_detection.py) | [영상](https://nugury-code.github.io/seokyeon-portfolio/assets/projects/astra/sql-injection.mp4) |

<details>
<summary><b>실제 콘솔 화면 보기</b></summary>

<img src="assets/console-overview.png" alt="네 실제 시연에서 발췌한 콘솔 메뉴와 탐지 결과" width="760">

시연 영상의 실제 화면을 모은 이미지입니다. 아래 재현용 입력은 이 화면의 운영 로그와 별개인 **가상 데이터**입니다.
</details>

## 빠른 실행

**Python 3.12 이상**에서 저장소를 내려받고, 루트 폴더에서 실행합니다. 네트워크 공격·DB·HR 서버·방화벽 접속 없이 탐지 코어를 확인합니다.

```bash
python -m pip install -r requirements.txt
python scripts/run_demo.py
python -m unittest discover -s tests -v
```

가상환경을 사용하는 경우 먼저 `python -m venv .venv`를 실행하고, Windows는 `.venv\Scripts\activate`, Linux/macOS는 `source .venv/bin/activate`로 활성화합니다.

예상되는 요약:

```text
PASS  브루트포스: login_bruteforce_fast=100
PASS  퇴사자 계정 접근: offboarded_access=85
PASS  권한 밖 접근: unauthorized_access=80
PASS  SQL Injection 입력 패턴: login_injection=100
PASS  정상 대조: 탐지 없음
PASS  서로 다른 접근의 분리: offhour_login=15, unauthorized_access=80
```

- 결과 파일: `demo-output/results.json` — 실행 후 생성, Git 제외
- 특정 시나리오: `python scripts/run_demo.py --scenario offboarded`
- 실행기는 임시 폴더에서 **기존 정규화 → 탐지 → 상관분석 → 이벤트 번호 처리**를 실행합니다. 새 탐지기로 결과를 대신 만들지 않습니다.
- 퇴사자 예제의 **85점은 같은 로그인 한 건의 70점+업무시간 외 15점 합산**입니다. 별개의 접근 두 건을 합친 결과가 아닙니다.

## 처리 구조와 담당 범위

```mermaid
flowchart LR
  A[프로그램 접근 기록] --> B[로그 서버·MariaDB]
  B --> C[수집·정규화]
  C --> D[규칙 탐지·위험 점수]
  D --> E[팀 대응 기능]
  E --> F[권한 회수·pfSense 차단]
  E --> G[AI 보고서]
  classDef own fill:#edf2e4,stroke:#617b4b,color:#23332b;
  class C,D own;
```

공개 실행은 가상 로그와 로컬 HR 어댑터를 사용하는 **탐지 재현 범위**입니다. 실제 팀 대응은 시연 영상에서 확인할 수 있습니다. 로그 적재·수집·탐지·대응이 순서대로 이어지므로 **각 단계의 1초 주기가 전체 1초 내 차단을 보장하지는 않습니다.**

## 문제 해결에서 확인한 점

| 문제 | 확인·조치 | 검증 근거 |
| --- | --- | --- |
| 같은 접근이 여러 탐지로 표시됨 | 동일 원본 로그의 일치 규칙을 모아 점수 합산, 관련 규칙 보존 | 85점 단일 항목·서로 다른 접근 분리·재실행 중복 방지 테스트 |
| 로그인 실패 일부가 DB에 남지 않음 | rsyslog 반복 축약과 JSON 적재 경로 확인, 축약 설정 수정 | 당시 격리 검증에서 입력 15회·원본 로그·파서·임시 DB 각각 15건 |
| 차단 전에 조작 가능한 구간 | 앱 응답과 로그 기반 사후 대응의 시점 구분 | 당시 접근 로그·조치 시작 기록 대조, 시연 영상 |

과거 환경의 검증 기록과 이번 공개본의 자동 테스트는 [검증 문서](docs/VALIDATION.md)에서 나눠 설명합니다.

## 코드 찾기

| 경로 | 역할 |
| --- | --- |
| [detection/pull_from_db.py](detection/pull_from_db.py) | MariaDB 로그 수집. 실제 연결은 기본 데모에서 실행하지 않음 |
| [detection/normalize.py](detection/normalize.py) | JSON Lines 로그를 공통 형식으로 정리 |
| [detection/classify.py](detection/classify.py) | 규칙 실행·동일 로그 합산·위험 점수·우선순위 |
| [detection/correlation.py](detection/correlation.py) | 서로 다른 탐지의 순서·시간 기반 상관분석 |
| [detection/pipeline.py](detection/pipeline.py) | 단계 실행·이벤트 번호 유지·결과 병합 |
| [config/](config/) | 가중치·규칙·합성 사용자 설정. 실제 접속 정보 제외 |
| [scripts/run_demo.py](scripts/run_demo.py) | 공개 재현용 실행기 |
| [tests/](tests/) | 경계값·정상 대조·네 시나리오·중복 및 합산 검증 |

## 해석 범위

- 규칙 기반 교육·캡스톤 프로젝트입니다. 기업용 보안제품의 운영 성능을 주장하지 않습니다.
- 로그인 인젝션은 입력 패턴 탐지이며, 실제 DB 침해 성공이나 모든 SQLi 변형 탐지를 증명하지 않습니다.
- 비밀값·실제 HR 명단·실행 로그·DB 덤프·VM 디스크·팀 대응 소스는 공개본에 포함하지 않았습니다.
- 원본 탐지 모듈, 공개용 어댑터와 샘플 데이터의 구분은 [SOURCE_SCOPE.md](docs/SOURCE_SCOPE.md)를 참고하세요.
