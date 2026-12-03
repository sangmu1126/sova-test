# 멀티클라우드 배치 예측과 검증 설계

Sova는 서비스 계약을 기준으로 여러 환경의 배치를 비교하고, 선택한 배치를 준비·이전·운영하는 플랫폼을 목표로 한다. 클라우드가 바뀌는 방향, 한 환경을 유지하는 기준선, 기능을 여러 환경에 분산한 혼합 배치를 같은 모델에 넣는다. 출발지 의존을 끊는 리허설은 배치 후 검증할 수 있는 시나리오다.

```mermaid
flowchart LR
    contract["서비스 요구와 의존성"] --> forecast["배치 예측과 후보 비교"]
    aws["AWS 제공 기능"] --> forecast
    gcp["GCP 제공 기능"] --> forecast
    azure["Azure 제공 기능"] --> forecast
    onprem["온프렘 Linux VM · RKE2 제공 기능"] --> forecast
    forecast --> review["예상 배치와 관측 대조"]
    observed["환경별 관측 파일"] --> review
    review --> handoff["검증 자료 준비와 기존 이전 절차"]
    handoff --> operations["횡단 관측, 보안, 비용"]
    operations --> contract
```

## 작업 단계

| 단계 | 입력 | 결과 |
| --- | --- | --- |
| 후보 설계 | 업무 요구, 예상 리소스, 의존 관계, 비용 범위 | 배치별 기능·보안·위치·연결 제약과 확인 질문. 이번에 구현 |
| 관측 대조와 등록 | 환경·자원 UID, 경로, 위치, 기능 관측 | 이번에 구현한 로컬 대조에서 차이와 누락 확인. 실환경 등록의 관측 수용과 서명 검증은 기존 등록·증거 수용 경로에서 처리 |
| 변경 준비 | 확정된 앱·환경 계약, 필요한 코드·설정 변경 | 샌드박스 결과, 변경 산출물 digest, 독립 검증과 승인 요청 |
| 실행과 복구 | 승인한 동결 계획, 방향별 자격, 최신 검증과 실행권 | 기존 실행 원장에 단계별 작업과 읽기 대조 기록. 쓰기 차단·동기화·전환·신규 요청 확인 |
| 지속 운영 | 실제 비용·횡단 지표·보안 사건 | 정책 위반과 비용 변동 표시, 변경 후보 재평가, 필요한 경우 별도 승인으로 재배치 또는 복귀 |

배치 제안에서 환경을 여러 개 선택해도 동일 데이터셋의 운영 writer는 계약으로 제한한다. 데이터 동기화·권한 이동·트래픽 변경은 동결된 계획과 기존 승인·실행 원장을 사용한다. 예상 리소스의 ID를 실제 리소스 UID처럼 쓰지 않는다.

## 입력 모델

예제는 주소·계정·비밀값 없이 주문 API와 주문 요약 기능을 묘사한다. 설계자가 예상값을 입력하며 제품명은 이 시나리오에서 선택한 백엔드 라벨이다. 서비스별 판매 지역, API 호환성, 실제 제공 기능, 가격은 현재 예제에서 가정한다.

| 데이터 | 형식과 해석 |
| --- | --- |
| 리소스 | 논리 ID, 역할, 기능 요구, 기능이 속한 영역. 실행·주 데이터·백업·AI 처리·보존·로그·키·산출물의 위치를 따로 지정 |
| 환경의 제공 기능 | 환경 ID, provider, 종류, 백엔드, 위치별 가정, 기능별 `supported`·`unsupported`·`unknown` |
| 의존 관계 | 방향, 읽기·쓰기·호출·사용·복제 유형, 필수 여부, 허용 경유 위치, 인증 TLS 등 필요한 경로 기능 |
| 배치 후보 | 모든 논리 리소스의 목적지 지정. 경로는 정확한 출발·도착 제공 기능 ID와 상태·위치·경로 기능에 결속한다. 비용을 같은 관측 기간과 통화로 입력 |
| 비교 기준 | 하나의 사용량 가정을 공유하고 모든 금액을 통화의 정수 최소 단위로 입력. 운영비·이전비·병행 운영 가정을 비용 근거에 표기 |
| 용량 가정 | 리소스별 `demand`와 환경별 `capacities`. CPU는 millicore, 메모리는 MiB, 저장소는 GiB 정수 단위로 입력 |

위치 값 `null`과 제공 기능·경로의 누락은 미확정이다. 요구 위치의 빈 목록은 위치 제한을 두지 않는 명시적 설정이며, 리소스의 빈 위치 객체는 위치 요구를 모델링하지 않았다는 뜻이다. 예를 들어 DB 주 데이터가 국내에 있다는 가정으로 백업 위치까지 국내라고 판정하지 않는다.

## 판정과 비교

- 필수 기능이 없거나 위치가 허용 범위를 벗어나면 `INCOMPATIBLE`이다.
- 필수 조건을 확인할 입력이 빠졌으면 `NEEDS_EVIDENCE`다. 같은 환경이어도 경로를 암묵적으로 허용하지 않는다. 배치 후보에서 제공 기능 ID가 바뀌면 기존 경로의 판정을 미확정으로 되돌린다.
- 주어진 필수 가정이 맞으면 `ASSUMPTIONS_MET`이다. 영역에 필수 가정을 선언하지 않으면 그 영역은 `NOT_MODELED`로 표시한다.
- 용량을 입력하면 환경별로 배치할 리소스의 공급량과 수요를 비교한다. 알려진 수요 합계가 가용량을 이미 넘으면 후보를 제외한다. 가용량이나 일부 수요를 모르면 누락으로 남긴다. `0`은 해당 리소스가 그 단위를 소비하지 않는다는 명시적 가정이다.
- 비용은 가정이 충족된 후보에 대해 비교한다. 컴퓨트·데이터·네트워크·보안·AI·관측·운영·이전 비용 범위를 합산한다. 누락 비용은 `null`로 유지한다. 한 후보의 상한이 나머지 후보의 하한보다 낮을 때만 단독 최저가를 제시한다.
- 모든 결과는 예상 상태로 남으며 `live_verified=false`, `authorizes_execution=false`다. 기존 여섯 영역의 실제 검증 요구를 결과에 함께 붙인다.

## 실행

```sh
sova platform-forecast examples/platform/order-summary-forecast.json
```

실제 배치를 구성하기 전, JSON의 `scenario_digest`를 검토 기록에 함께 남긴다. 10개 배치 후보는 주문 API·첨부·AI 요약에 필요한 같은 10개 구성 요소와 10개 의존 관계를 비교한다. AWS 기준선, GCP 관리형, AWS·GCP 혼합과 함께 다음 배치를 확인할 수 있다.

| 배치 | 예상 구성 | 예제 판정 |
| --- | --- | --- |
| Azure 관리형 (`azure-managed`) | Application Gateway, Container Apps, PostgreSQL Flexible Server, Azure Blob용 앱 어댑터, Entra OIDC, Key Vault, Azure OpenAI 지리 범위 배포, OpenTelemetry, Harbor 실행기 | 입력 가정 충족 |
| 온프렘 Linux VM (`onprem`) | VM 컨테이너 런타임, PostgreSQL, S3 호환 저장소, 로컬 추론 | AI 보존 위치와 통제 가정 미확정. 운영 인력 비용도 미입력 |
| 온프렘 RKE2 (`onprem-rke2`) | RKE2 앱과 작업자, PostgreSQL, S3 호환 저장소, OIDC, OpenBao, 로컬 추론, OpenTelemetry, Harbor 실행기 | 입력 가정 충족. VM과 다른 용량·운영비 적용 |
| Azure·온프렘 혼합 (`hybrid-azure-onprem`) | Azure에 진입점·앱·작업자·신원·비밀·관측·실행기, RKE2에 PostgreSQL·첨부 저장소·AI | 필수 경로 네 개의 연결·경유 위치·인증 TLS 근거가 미확정 |
| Azure Global AI (`azure-global-ai-outside-policy`) | Azure 관리형 배치에서 AI 배포만 교체 | 처리 위치에 허용 범위 밖 국가가 있는 입력을 차단. 보존 위치는 독립적으로 평가 |

Azure Blob은 앱 어댑터 사용을 가정한다. OIDC 로그, DB와 객체 백업, AI 보존, 키 백업의 위치는 이 예제의 합성 입력이다. 한국 내 Azure OpenAI 모델 가용성도 배포 전에 별도로 확인해야 한다. Global AI 예제의 한국·일본은 국내 처리 조건을 시험하는 입력이며 서비스의 전체 처리 범위를 나타내지 않는다. [Microsoft Foundry 처리·보존 위치](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy?+tabs=azure-portal&view=foundry-classic)

혼합 배치는 DB·객체·AI 호출의 앱 쪽 경계부터 온프렘 대상까지 따로 확인한다. 현장 인수에서는 승인된 경유 구간, 양쪽 신원과 TLS 검증, 경로 장애 시 쓰기 보류·재시도, 로그의 민감정보 제거·보존 위치를 확인한다. RKE2의 용량 합계는 예제 수요와 비교한 결과다. 실제 초기 인수에는 노드 장애 시 여유분, 저장소 복구, 추론 가속기와 모델 용량 확인이 필요하다.

### 대응 환경에서 수집한 파일과 비교

```sh
sova platform-review examples/platform/order-summary-forecast.json \
  examples/platform/order-summary-readback.json \
  --candidate gcp-managed \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75
```

대조 파일의 후보 ID와 시나리오 digest는 검토할 값과 같아야 한다. 리소스의 환경·provider·백엔드·종류와 위치·기능을 비교하고, 연결 기록의 양쪽 UID를 해당 리소스와 대조한다. 다른 계획의 파일이나 범위 밖 리소스는 거부한다. 예제 대조에서는 AI 보존 위치가 정책을 위반하고, DB 백업 위치가 빠져 있고, API→DB 연결 기록은 교체 전 UID를 참조한다.

Azure·온프렘 혼합 배치는 같은 명령에서 대조 파일을 `examples/platform/azure-onprem-readback.json`으로, 후보 ID를 `hybrid-azure-onprem`으로 바꾼다. 온프렘 DB 백업 위치 누락과 Azure API→온프렘 DB 경로의 과거 UID를 함께 표시한다. 객체·AI·작업자 DB의 연결 근거도 미확정으로 유지한다.

#### 환경별 관측 파일을 모으기

혼합 배치의 별도 수집물이 있다면 환경별 파일을 다음처럼 묶는다. 예시의 `--as-of`는 보존된 합성 입력을 같은 시각으로 재현하기 위한 옵션이다. 기본값은 평가 시점이며, 허용하는 관측 경과 시간은 기본 300초다.

```sh
sova platform-capture examples/platform/order-summary-forecast.json \
  examples/platform/hybrid-capture-azure.json examples/platform/hybrid-capture-rke2.json \
  --candidate hybrid-azure-onprem \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75 \
  --as-of 2026-12-04T01:02:00+09:00
```

각 파일은 같은 시나리오 해시와 후보에 묶고 환경은 한 번만 받아들인다. 자원은 자신의 환경에, 방향이 있는 경로는 출발 환경에 기록한다. 미래·기한 초과·다른 후보 파일과 잘못된 환경의 기록은 거부한다. 미수집 환경과 개별 파일의 해시·관측 시각을 결과에 남기며, 합친 관측의 시각은 가장 오래된 파일을 따른다. 하나가 빠지면 누락은 유지된다.

`--format readback`은 합친 관측만 출력한다. 이 파일을 `platform-workspace --readback`이나 `platform-review`의 입력으로 사용한다. `--format workspace`는 콘솔이 읽는 파일을 바로 출력하며, 같은 관측 대조에 결속된 각 수집 파일의 해시·시각과 누락 환경도 담는다. 파일을 합치는 동안 클라우드 연결이나 수집자 인증을 수행하지 않는다.

| 상태 | 필요한 조치 |
| --- | --- |
| `POLICY_BLOCKED` | 필수 기능·데이터 위치·연결 조건 위반을 해결 |
| `DRIFT` | 예상값과 수집 입력이 다른 지점 확인 |
| `INCOMPLETE` | 관측되지 않은 필수 항목 재수집 |
| `REVIEW_REQUIRED` | 확인된 새 정보를 바탕으로 후보 가정 재검토 |
| `MATCH_WITHIN_INPUT` | 검토 범위에서 일치 확인. 실제 실행에 사용할 근거는 인증된 등록·검증 절차로 수용 |

두 명령 모두 로컬 파일을 사용한다. 대조 기록에는 관측 파일 digest와 시각을 함께 표시한다. 관측 파일의 발행자 서명·현재 권한·운영 설정은 기존 수용 경로에서 확인한다. 이 예제는 합성 데이터다.

### 브라우저용 검토 보고서

두 명령에 `--format html`을 추가하면 브라우저에서 열 수 있는 단일 파일을 출력한다. 배치 보고서에서 후보를 펼쳐 여섯 영역의 가정, 이전 후에도 사용하는 출발지 공급자, 예상 리소스와 의존 경로를 확인할 수 있다. 대조 보고서는 예상값과 파일의 입력값을 나란히 표시한다.

```sh
sova platform-forecast examples/platform/order-summary-forecast.json --format html > forecast.html
```

보고서는 외부 스크립트·폰트·웹 서버를 사용하지 않는다. 기본 출력은 기존 자동화에 사용할 수 있는 JSON이다.

### 배치와 인계 리허설을 한 파일로 내보내기

```sh
sova platform-workspace examples/platform/order-summary-forecast.json \
  --readback examples/platform/azure-onprem-readback.json > placement-workspace.json
```

배치 가정을 충족하고 단일 출발 환경에서 다른 단일 환경으로 하나의 DB를 옮기는 후보는 로컬 인계 리허설을 제공한다. 기존 상태 전이 엔진이 정상 전환, 활성화 응답 유실로 인한 보류, 사후 업무 조건 위반으로 인한 별도 복귀 계획 필요 상태를 재현한다. 같은 후보의 대조 결과가 불일치·미완료이면 리허설을 보류한다. 대조를 생략한 경우에는 가정만으로 리허설한다.

리허설은 시나리오 digest, 후보, 제공 기능 ID, 해당 후보의 대조 digest에 결속된다. 운영용 계획 파일, 승인 서명, 실행권과 검증 증거를 발급하지 않는다. 순방향은 쓰기 정지 후 복사 전략을 사용한다.

주문 예제는 전환 후 업무 검증 실패가 확인되면 별도 복귀 초안을 표시한다. 초안은 순방향 해시와 쓰기 세대를 가리킨다. 역방향 동기화 리허설에서 사용자가 성공 응답을 받은 신규 주문을 독립 대조한다. 신규 주문을 찾지 못하면 원래 환경을 다시 열기 전 보류하고, 보존 확인 시에만 더 높은 쓰기 세대로 나머지 단계를 재생한다. 활성화 응답이 유실된 경우에는 목적지 쓰기 상태를 확인해야 하므로 이 복귀 리허설을 열지 않는다. 혼합 배치의 다중 실행 단위와 실제 복귀 실행은 별도다.

## 적용 범위

용량 합계는 정상 운영을 가정한 환경 단위 예산이다. 실제 노드 배치, 클라우드 쿼터, HA 여유분, 이전 중 양쪽 동시 수용량은 별도 인수에서 확인한다. 클라우드 가격 조회, 실제 용량·지연·가용성 측정, provider 자격 발급은 후속 단계다. 배치 예측 뒤 계획의 상태를 확인하려면 [이전 리허설](../contract-foundation.md#로컬-리허설), 요청 결과의 누락·중복을 확인하려면 [로컬 주문 대조](../migration-production-qualification.md#로컬-주문-결과-대조)를 사용한다.

### 이전과 복귀 중 양쪽을 유지할 용량

```sh
sova platform-capacity examples/platform/order-summary-forecast.json \
  examples/platform/order-summary-transition-capacity.json \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75
```

출발지 단독, 정방향 동시 운영, 복귀 동시 운영, 목적지 단독을 비교한다. 동시 운영 구간에는 출발지 배치를 보존하고 변경된 제공 기능에 목적지 사본을 추가한다. 같은 환경의 다른 제공 기능도 사본으로 센다. 같은 제공 기능은 재사용을 가정한다. 재사용을 가정한 구성에서 새 버전·장애 대비용 사본이 더 필요하면 환경별 추가 수요에 반영한다.

각 환경의 `capacities`는 이 앱과 이전 작업에 쓸 수 있다고 가정한 용량이다. 업체 쿼터, 다른 워크로드, 고가용성 여유분을 감안한 값을 넣는다. 정방향·복귀 부하는 각각 입력한다. 사용하지 않는 차원은 0, 아직 모르는 차원은 미기입 또는 `null`이다. 알려진 수요만으로 이미 용량을 초과하면 부족으로 표시한다.

예제의 온프렘 저장소는 평상시 560 GiB를 사용한다. 정방향 복제 중 임시 저장소 180 GiB를 더하면 예상 수요가 740 GiB로, 700 GiB 예산을 초과한다. 계산은 실행 자격을 발급하지 않으며 CPU·메모리·저장소 추정에 한정한다. 실제 노드 스케줄링과 이전 네트워크 대역폭 시험은 따로 수행한다.

### 변경분 추격과 쓰기 정지 예산

```sh
sova platform-replication-budget examples/platform/order-summary-forecast.json \
  examples/platform/order-summary-replication-budget.json \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75
```

이동할 데이터베이스의 실제 방향을 제공 기능 ID와 시나리오 해시로 고정한다. 초기 복사와 이후 변경분 적용을 순차로 계산하고, 복사 중 생기는 변경분을 저장해야 할 용량에 포함한다. 실효 변경분 적용률이 최대 쓰기 발생률보다 커야 허용 지연까지 따라잡을 수 있다.

쓰기 정지 예상치는 쓰기 차단·진행 중 요청 종료·최종 검증·경로 변경에 걸리는 고정 시간 예산과, 새 쓰기가 막힌 시점에 남은 변경분의 적용 시간을 합산한다. 운영에서는 쓰기 차단과 진행 중 트랜잭션 종료 후 실제 지연이 입력 상한을 충족하는지 확인해야 한다. 응답 재시도와 사용자 체감 중단 시간, 연결 세션 재접속은 별도로 측정한다. 바이트 입력은 쓰기와 복제 적용을 같은 변경 로그 기준으로 비교한다.

100 GiB 주문 데이터 예제에서 정방향은 준비 약 106분 36초, 쓰기 정지 13.2초로 입력 예산을 충족한다. 복귀 방향은 쓰기 발생률과 적용률을 모두 초당 2 MiB로 가정해 추격 가능성을 충족하지 못한다. 양방향 요구를 모두 충족해야 전체 추정이 통과한다. 입력 누락은 자료 부족으로 남긴다. 업무 결과 대조, 쓰기 주체 관리, 실제 데이터 보존을 별도의 게이트에서 확인한다.

실제 서비스 계약과 비교하려면 `--service-contract`로 계약 파일을, `--tenant`로 해당 테넌트 ID를 함께 지정한다. 계약의 서비스 ID가 배치 시나리오의 애플리케이션과 일치해야 한다. 쓰기 정지 예산은 방향별 가정과 계약의 허용 상한 중 더 작은 값이다. 결과에는 계약 리비전과 해시를 남긴다. 이 대조는 로컬 계약 파일의 정규화와 일치 확인이다. 인증된 계약 등록 및 승인은 기존 절차에서 진행한다.

### 가능한 배치 조합 찾기

```sh
sova platform-search examples/platform/order-summary-forecast.json \
  examples/platform/order-summary-search.json \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75 \
  --budget 160
```

함께 배치할 구성 요소를 그룹으로 선언하고 그룹마다 허용하는 배치를 명시한다. 각 구성 요소는 하나의 그룹에 속한다. 경로 가정은 연결 ID와 양쪽 제공 기능 ID가 정확히 맞는 항목에서만 가져온다. 해당 항목이 없으면 같은 환경에서도 연결을 미확인으로 둔다.

예제는 AWS·GCP·Azure·온프렘 VM/RKE2를 섞은 150개 조합을 평가한다. 4개는 입력 가정이 충족되고, 121개는 추가 정보가 필요하며, 25개는 필수 조건을 위반한다. 이 숫자는 합성 입력의 결과다. 탐색 상한에 걸리면 `SEARCH_INCOMPLETE`를 유지하고 평가 건수와 전체 조합 수를 함께 보여 준다. 비용은 입력되지 않은 상태이며 자동 순위를 매기지 않는다.

예시 결과 중 한 후보를 검토한 뒤 같은 명령에 `--select 후보-ID`를 주면 선택 결과를 배치 파일로 출력한다. 이미 같은 배치와 경로를 가진 후보는 `existing_candidate_id`로 표시하며 그 후보의 비용 입력과 시나리오 해시를 보존한다. 새로운 후보를 추가하면 해시가 바뀌므로 이전 관측 기록은 새 배치 검토에 그대로 사용하지 않는다. 같은 콘솔 흐름에서 보려면 출력 파일을 `platform-workspace`에 전달한다.

### 실환경 인수에 필요한 근거 초안

```sh
sova platform-intake examples/platform/order-summary-forecast.json \
  examples/platform/order-summary-intake.json \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75 \
  --as-of 2026-12-04T01:03:00+09:00
```

이동할 구성 요소를 단위로 나누고 각 단위에 출발·목적지 등록 범위와 코드·설정·정책·환경 해시를 연결한다. 한 단위는 한 방향을 가진다. 이동 대상 누락·중복, 같은 등록 범위 재사용, 기한이 지난 초안은 거부한다. 필요한 쓰기 경로가 단위 경계를 넘으면 별도 조정 항목으로 남긴다.

단위별로 기존 여섯 영역의 24개 검증, 통과가 필요한 단계와 검증기 계약을 출력한다. 각 항목은 인증된 근거가 필요한 상태다. 실제 등록과 서명 검증은 기존 수용 경로에서 별도로 수행한다. 배치 가정이나 리허설의 완료를 실환경 인수 성공으로 사용하지 않는다.

등록 호스트가 특정 인수 초안을 기존 승인 계획과 대조할 때는 `PlacementIntakeApprovalCheck`를 사용한다. 호스트는 양쪽 범위의 조회 권한과 계획에 등록된 초안 해시를 확인하고, 목적지 범위와 검증 프로그램 해시에 해당하는 서명 근거를 제공한다. 서비스는 기존 저장 계획과 승인 원장을 읽어 프로그램 해시, 승인 유효성, 해당 단계의 필수 근거를 확인한다. 반환값은 조회 시점의 판정이다. 단계 실행 시에는 기존 실행기가 판정·승인·권한을 다시 확인한다. 호스트가 초안의 등록과 검증 근거의 출처를 소유한다.

호스트의 인수 등록은 `PUT /v1/tenants/{tenant}/applications/{application}/plans/{plan}/placement-intake`에서 처리한다. 해당 테넌트의 등록 역할만 `scenario`, `binding`, `scenario_digest`, `unit_id`를 제출할 수 있다. 서버에서 해시를 다시 계산하고, 이미 등록된 현재 단계의 계획과 출발·목적지 범위·검증 프로그램이 맞을 때 저장한다. 같은 입력은 재시도할 수 있고, 같은 계획에 다른 초안을 등록하면 충돌로 응답한다. 같은 주소의 `GET`은 등록된 해시와 행위자를 반환한다.

등록된 초안과 계획의 관계는 PostgreSQL 테넌트 격리와 이력으로 보존한다. 등록은 승인 발급이나 실행을 수행하지 않는다. 운영 호스트에 반영하려면 기존 단계 계획 게시 경로와 권한을 유지하고, 스키마 마이그레이션을 배포 절차에서 적용한다.

### 기존 Kubernetes 환경의 준비 상태 대조

```sh
sova platform-k8s-readiness examples/platform/k8s-readiness-binding.json \
  examples/platform/k8s-readiness-snapshot.json --as-of 2026-12-04T01:03:00+09:00
```

대상 클러스터·네임스페이스·서비스·배포의 UID를 지정하고, 서비스 selector와 조회 전후 resourceVersion을 비교한다. 배포마다 최신 세대가 원하는 수만큼 준비됐는지 확인한다. 서비스에 속한 EndpointSlice에서 종료 중인 엔드포인트를 제외하고, 준비 상태가 명시된 엔드포인트를 센다. Service가 미준비 주소를 게시하도록 설정돼 있으면 별도로 표시한다.

이 명령은 합성 예제와 운영자가 별도로 수집한 파일 모두를 처리한다. 결과에는 수집 시각과 입력 해시, 배포별 상태와 엔드포인트 수가 표시된다. 수집 파일의 출처 검증과 실제 HTTP·업무 요청 확인은 독립적으로 수행한다. 여러 API의 조회를 하나의 원자적 스냅샷으로 보장하지 않으며, 서비스 버전 비교는 조회 중 서비스 변경만 탐지한다.

[Kubernetes EndpointSlice 공식 문서](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/)

### 목적지 런타임과 이미지 플랫폼 대조

```sh
sova platform-image-fit examples/platform/order-summary-forecast.json \
  examples/platform/order-api-image-binding.json examples/platform/order-api-oci-index.json \
  --expect-digest aef34938f358dd2b5ecae5cadce9cd5281e87f8a3e568ecef379e04196e1ae75
```

시나리오의 후보, 구성 요소, 대상 제공 기능에 이미지 인덱스를 연결한다. 원본 바이트의 SHA-256이 선언한 digest와 같아야 한다. 필요한 OS·CPU·변형을 명시하며, 같은 플랫폼으로 둘 이상의 설명자가 있거나 운영체제 기능 요구를 확인할 수 없으면 검토를 보류한다. 중첩 인덱스와 해석되지 않은 설명자는 네트워크에서 가져오지 않고 미검토로 표시한다.

합성 예제에서 주문 API는 `linux/amd64`와 `linux/arm64/v8`를 요구한다. 각 항목에서 확인하는 것은 인덱스 설명자의 존재와 연결된 digest다. 실제 배포 전에는 레이어와 설정, 서명·SBOM·이미지 정책, 각 아키텍처에서의 기동 및 업무 요청을 검증한다.

[OCI Image Index 공식 명세](https://github.com/opencontainers/image-spec/blob/main/image-index.md)
