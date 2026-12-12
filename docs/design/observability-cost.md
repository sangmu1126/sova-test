# 비용 통합과 OpenTelemetry 횡단 관측

상태: 비용 비교 계약과 실제 Collector·SDK 경로의 첫 구현이다. 전체 관측 backend·청구 수집은 남아 있다.

## 공통 신원과 관측

클라우드·온프레미스에 로컬 OTel Collector를 배치하고 승인된 경계의 gateway로 전달한다. tenant/app/environment/resource/deployment/revision/operation/trace 식별자를 연결한다. 지표·로그·trace는 Prometheus 계열 저장소, Loki, Tempo 등의 교체 가능한 backend로 보낸다. 실제 선택과 HA·보존·부하는 자격 시험에서 고정한다.

Collector는 workload identity·mTLS·tenant 인가를 적용한다. 토큰·DB URL·prompt·원문·고카디널리티 필드를 제거·제한하고 제한된 큐·재시도·디스크 buffering·수집 손실 지표를 둔다. 제어면 또는 수집 서버 단절 시 정상 앱 운영이 중단되지 않아야 한다. 관측이 오래되면 unknown으로 표시하고 자동 이전 근거로 쓰지 않는다.

trace는 샘플링되고 일부 요청은 계측되지 않을 수 있다. 관측 span을 전체 트래픽·청구 정본·감사 WORM 기록으로 취급하지 않는다. 실제 호출·구성상 의존·잠재 영향은 지도에서 구분한다.

## 비용 모델

| 값 | 의미 |
| --- | --- |
| billed | provider의 확정 청구·정산 |
| provisional | 아직 조정될 수 있는 사용·청구 자료 |
| estimated | 가격 출처와 측정 사용량에 근거한 계산 |
| forecast | 예측한 부하·기간·가정에 따른 전망 |

통화·환율일·세금·할인·약정·미배분 비용과 공유 자원 배분식을 함께 보인다. 관측 부하만으로 확정 요금을 만들지 않는다. 가격·사용량의 출처·유효기간·누락 범위를 보존한다. 앱별 비용 배분과 계정 총액을 중복 합산하지 않는다.

온프레미스는 장비·전력·지원·운영 인력·감가상각의 TCO와 실제 추가 현금 비용을 분리한다. 남은 약정·잔류 저장·backup·공인 주소·회선·출발 egress·데이터 복사·동시 운영 기간도 이전 경제성에 포함한다.

## 배치 제안과 폐쇄 루프

### 2026-12-05 온프레미스 추정비 API와 화면

감사 조회용 앱 등록에 `onprem_tco: {"file": "/절대/경로/비공개-추정서.json", "environment_id": "vm"}`을 선택적으로 추가한다. 입력은 스키마 `version: 1`, `tenant_id`, `application_id`, `environment_id`, 통화, 기간(`period_hours`), `workload_sha256`, `slo_sha256`, 관측·만료 시각(`observed_at`, `valid_until`), 배분 근거(`allocation_ref`), `compute`, `recurring`을 포함한다.

`compute`는 `hardware_purchase`, `rated_lifetime_hours`, `allocation_share`, 앱에 배분된 실측 `measured_kwh`, `electricity_rate`, `source_ref`, `source_sha256`을 받는다. `recurring`에는 `storage`, `network`, `backup`, `operations`, `shared`의 같은 기간 금액과 출처(`amount`, `source_ref`, `source_sha256`)가 모두 필요하다. 수치 입력은 소수 문자열이다. 운영 인력과 지원 비용은 `operations`에 귀속하고 이미 계산한 항목을 공유 비용에 중복 포함하지 않는다.

콘솔은 총 운영비와 감가상각·전력을 분리한다. 앱이나 환경이 다르거나 비용 항목이 누락되면 미확인, 기한이 지나면 과거 기록으로 표시한다. 금액 비교는 별도로 같은 부하·SLO·기간·통화를 증명해야 한다. 이번 검증은 합성 비용 입력을 사용했다. 실제 전력·장비 원가·공급자 청구는 운영자가 제공한 기록에서 수집해야 한다.

### 2026-12-07 등록된 추정비 비교

기존 관측 등록에 `cost_comparison`을 선택적으로 추가할 수 있다. 운영자가 보관한 비공개 JSON 파일의 SHA-256, 출발지·목적지 환경, 공통 부하와 서비스 목표의 SHA-256, 비교 기간을 함께 등록한다. 파일에는 등록된 두 환경의 운영비 6종과 해당 방향의 일회성 비용 3종을 각각 적는다. 통화와 기간이 같은 비용을 비교하고, 중복 또는 누락 항목을 거부한다. 파일 해시, 앱, 방향, 목표 중 하나라도 바뀌면 금액을 표시하지 않는다. 만료된 비교의 금액도 숨긴다.

이 조회는 기존 앱 감사 권한으로 보호한다. 화면의 순절감은 추정 금액이고, 원문 위치와 개인 출처 식별자는 화면에 보내지 않는다. 실제 요금은 별도 청구 귀속 모델을 따른다. 비교가 유리해도 이전 계획을 생성하거나 승인하지 않는다.

손익 판단은 동일 기간의 운영비 차이와 전환 비용을 곱셈으로 같은 단위에 맞춘 뒤 비교한다. 시간당 금액을 먼저 나눌 때 생기는 반올림으로 정확한 손익분기점이 절감으로 표시되는 것을 막는다. 입·출력은 부동소수점으로 변환하지 않는다.

### 검증 근거에 연결한 배치 검토 후보

`cost_comparison.qualification`에 등록된 `program_sha256`과 `run_id`를 지정하면 비용 비교 옆에 배치 검토 상태를 제공한다. 이 경우 `workload_sha256`은 실제 전환 원장에 기록된 이전 단위 지문이고, `slo_sha256`은 현재 서비스 계약의 `spec.availability`를 정규 JSON으로 해시한 값이다.

일회성 비용을 뺀 순절감이 양수인 경우에만 검증 결과를 조회한다. 같은 현재 계약·출발지·목적지·이전 단위에 대한 검증 프로그램의 최신 서명, 실제 전환 및 안정화 원장, 독립 클라이언트 영수증이 모두 유효하면 배치를 검토할 후보로 표시한다. 보안 보류가 새로 열리거나 근거가 만료되면 검토 상태도 보류한다. 유효기간은 비교 자료와 검증 자료 중 먼저 끝나는 시각이다. 지역별 배치·승인·실행은 별도의 흐름이 담당한다.

실제 TLS PostgreSQL과 이전 실행기를 사용한 시험에서 후보 표시, 검증한 이전 단위와 다른 비용 파일의 보류, 보안 보류 등록 후 후보 소멸을 확인했다. 비용 수치는 시험용 추정 입력이다.

### 클라우드별 FOCUS 청구 자료

같은 운영 구간을 비교할 때에는 각 환경의 등록에 `charge_window: {"start": "<시작 시각>", "end": "<종료 시각>"}`와 `environment_tag`를 함께 지정한다. 시작은 포함하고 종료는 제외한다. 이 경우 CSV에서 `ChargePeriodStart`와 `ChargePeriodEnd`를 내보내고, 앱·테넌트·환경 태그가 모두 일치한 행을 사용한다. 월별 청구서 기간과 실제 과금 구간은 따로 보여 준다. [FOCUS 과금 구간](https://focus.finops.org/docs/specification/v1-2/features/data-granularity/)

등록 구간에 완전히 들어온 금액만 합산한다. 경계에 걸친 행을 나눌 기준이 없으면 해당 환경의 비용을 미확인으로 둔다. 공급자별 약정·환불·공유 자원 등 장기간 과금은 승인된 배분 자료가 필요하다. 이전 기간이나 다른 환경의 요금을 합치지 않으며, 파일과 구간이 바뀐 집계는 기존 등록으로 읽을 수 없다.

운영자 비공개 등록의 앱 항목에 `focus_billing`을 사용한다. 공급자가 내보낸 FOCUS 자료에서 필요한 열만 뽑은 UTF-8 CSV를 환경당 한 개, 최대 세 개 등록한다. 각 항목에는 `provider`(`aws`, `gcp`, `azure`), 원문의 `provider_name`, `environment_id`, 절대 `file` 경로와 `file_sha256`을 둔다. 청구 계정·하위 계정·통화, 해당 청구 기간(`period_start`, `period_end`) 및 파일 취득·만료 시각(`collected_at`, `valid_until`)을 적는다. `tenant_tag`와 `application_tag`는 등록된 테넌트·앱 값과 대조할 태그 키다. FOCUS 기준은 각 공급자 문서를 따른다. [FOCUS 1.2 열](https://focus.finops.org/docs/specification/v1-2/columns/) · [AWS](https://docs.aws.amazon.com/cur/latest/userguide/table-dictionary-focus-1-2-aws-columns.html) · [Google Cloud](https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/focus-export) · [Azure](https://learn.microsoft.com/en-us/azure/cost-management-billing/dataset-schema/cost-usage-details-focus)

선별 열은 `ProviderName`, `BillingAccountId`, `SubAccountId`, `BillingCurrency`, `BillingPeriodStart`, `BillingPeriodEnd`, `BilledCost`, `EffectiveCost`, `Tags`다. `Tags`는 JSON 객체로 내보낸다. 공급자가 내보내는 `x_ChargeId`가 있으면 원본 그대로 유지한다. 청구 기간 끝은 제외하며, 날짜 또는 UTC 자정의 타임스탬프를 받는다. 금액은 CSV에 지수 표기 없는 십진 문자열을 사용한다. 최대 1 MiB, 4,096개 행을 읽는다. 파일은 실행 사용자 소유의 비공개 일반 파일이어야 한다.

청구 기준 금액과 약정 상각을 반영한 금액을 각각 합산하고, 통화와 청구 기간을 환경별로 유지한다. 같은 청구 행 ID의 반복과 중복 항목을 포함한 태그 객체를 거부한다. 앱에 귀속되지 않은 비용은 합계에서 제외하며, 행이 없거나 범위가 확인되지 않으면 미확인으로 표시한다. 화면에는 원문·계정·태그가 포함되지 않는다. 청구 확정 여부와 전체 비용·환율·환경 간 경제성은 별도 검증 범위다. 시험은 세 공급자의 문서 형식을 따르는 합성 CSV를 사용했다.

범위에 해당하는 청구 항목이 없는 경우와 파일·해시·행 형식이 올바르지 않은 경우를 콘솔에서 구분한다. 한 환경의 손상된 파일은 그 환경의 금액만 미확인으로 표시하며 다른 환경의 유효한 금액을 유지한다.

같은 공급자·청구 계정·하위 계정의 겹치는 과금 구간은 등록 환경들이 같은 환경 태그 키를 쓸 때만 함께 등록할 수 있다. 각 행의 태그 값으로 등록 환경 하나에만 귀속한다. 태그 키가 없거나 서로 다르면 같은 금액을 두 환경 비용으로 표시할 수 있으므로 등록을 거부한다. 종료 시각과 다음 시작 시각이 같으면 두 구간은 겹치지 않는다.

보안·레지던시·가용성·기능·지연·용량을 필수 조건으로 먼저 평가한다. 통과한 후보만 동일 기간·부하·서비스 수준으로 비용을 비교한다. 절감액 범위·가격 신뢰도·전환 비용·회수 기간·감도와 탈락 이유를 제시한다.

`관측 → 조건 충족의 지속 확인 → 후보 비교 → 비용/위험 검토 → 승인 → 이전 → 효과 검증`을 따른다. hysteresis·최소 유지 시간·cooldown·횟수/금액/범위 한도로 왕복 이동을 막는다. 비용 지표만으로 쓰기 이전을 즉시 실행하지 않는다. 자동 실행은 정확한 정책·기한·한도 내 사전 승인된 경로만 허용한다.

## 시험

수집 지연·중복·누락·clock skew·tenant 위조·수집기 과부하·고카디널리티·위치 위반·청구 지연·환율·공유 배분 오류를 주입한다. 대시보드의 수치가 어떤 시각과 범위를 나타내는지 추적 가능해야 한다. 이전 후 비용·SLO가 개선되지 않으면 새 계획을 제안하며 데이터 손실을 동반한 자동 복귀를 하지 않는다.

## 2026-11-02 구현 경계

공식 Collector 0.164.0 이미지를 digest로 고정한 구성 생성기와 최소 OTLP projection을 추가했다. 별도 생산자 listener·mTLS·bearer를 사용하고 자원 신원은 등록값으로 덮어쓴다. HTTP server span만 허용하며 알려진 route/method/status 외 속성·이름·scope 정보는 정리한다. event/link가 있거나 등록되지 않은 경로인 span은 버린다. 실제 컨테이너와 상담앱 SDK 전송·인증 거부를 시험했다.

projection은 인증된 Collector 전송만 수용한다. raw OTLP는 디스크에 저장하지 않는다. 수집 손실이 미확인일 때 0으로 가정하지 않으며 sampled window는 전체 트래픽·청구·불변 감사가 아니다. 등록 만료는 수신 projection에서도 검사한다. 공급자가 허용 필드에 숨긴 데이터를 포함한 범용 DLP나 metrics/logs/trace 저장 backend·HA까지 자격을 부여한 것은 아니다.

2026-12-05 회귀 시험에서는 Collector 인증의 명시적 거부를 수신 경계에서도 차단하고, 필터링되지 않은 span 이벤트나 링크가 남아 있으면 배치를 거부하도록 했다. 고정 arm64 Collector에서 TLS·발행자 인증·두 환경의 HTTP 추적과 함께 단위·통합 시험 12개가 통과했다.

### 2026-12-07 로그와 표본 지표

등록 생산자가 `operational_signals`를 활성화하면 준비·저하·복구 세 이벤트만 같은 발행자 인증을 거쳐 전송한다. Collector가 로그 본문, 문자열 심각도, 임의 속성을 제거한다. 표본 HTTP 건수와 지연 분포는 정규화한 서버 trace에서 생성한다. 분류는 등록된 경로와 HTTP 코드로 제한하며, 별도 Collector 인스턴스 식별자로 중복 기록 주체를 구분한다. 시계열 상한에 닿은 경우 overflow를 총 트래픽이나 정확한 경로별 수치로 해석해서는 안 된다.

상담 앱의 외부 전송은 운영자 소유의 `CONSULTATION_OTLP_CONFIG_FILE`로 설정한다. 소유자 전용 설정 파일은 `origin`, `ca_file`, `cert_file`, `key_file`, `token_file`을 담으며 등록된 HTTPS 주소로만 추적과 로그를 전송한다. 프록시 환경 변수와 리디렉션은 사용하지 않는다. `/health`의 첫 정상 응답, 저하, 이후 복구에만 본문 없는 이벤트를 발행한다. 동일 상태의 반복 응답은 로그를 추가하지 않는다. 실제 최소 Collector에서 상담 앱의 HTTP 상태를 200 → 503 → 200으로 제어하고, 중복을 포함한 5회 요청에서 이벤트 3개와 각각의 trace ID를 확인했다. 실제 DB 장애 감지와 운영 경보 전달은 이 시험에 포함되지 않았다.

수신기에서도 Collector의 인증과 등록된 환경·앱·리소스·배포 digest를 확인한다. `project_otlp_health_events`는 준비·저하·복구 코드, 발생 시각, 추적과 span ID만 반환한다. Collector를 거쳤어도 본문이나 임의 속성이 남은 경우, 미래·오래된 시각, 다른 환경 범위, 동일 span의 다른 사건은 수신을 거부한다. 같은 배치에서 재전송된 동일 사건은 한 건으로 처리한다. 단위 및 실제 Collector 시험 24개가 통과했다.

정규화한 표본은 별도 PostgreSQL 스키마에 기록할 수 있다. 수집 역할은 추가, 조회 역할은 조회만 할 수 있다. 기존 이전 계획·실행 원장은 두 역할에서 접근할 수 없다. 테넌트 행 정책과 앱·환경·리소스·배포 범위가 적용되며 동일 이벤트의 정확한 재전송만 허용된다. 로그가 trace보다 먼저 도착해도 이후 같은 `/health` 요청의 HTTP 상태와 시간이 일치하면 연결되고 불일치와 누락은 따로 구분된다. 시간순 최근 표본 조회는 최대 64건이다. 실제 TLS PostgreSQL과 최소 Collector를 사용한 26개 시험이 통과했다. 운영 보존 정책과 장애 알림은 별도 단계에 있다.

운영 관측 등록의 `workload_health`에 환경 `environment_id`, 업무 자원 `resource_id`, `deployment_digest`, `valid_until`을 추가하면, 앱 감사 권한이 해당 배포의 최근 5분 상태를 조회한다. API에는 별도 읽기 전용 PostgreSQL 역할의 `SOVA_WORKLOAD_TELEMETRY_READ_DSN_FILE`을 제공한다. 연결은 단일 호스트·TLS 호스트명 검증·CA를 요구한다. 콘솔은 최근 이벤트가 없을 때, 등록이 만료됐을 때, 데이터베이스를 읽지 못할 때를 각각 표시한다. 실제 TLS PostgreSQL·Collector·인증된 API 시험 27개와 콘솔 101개 및 빌드가 통과했다.

전용 `sova-service serve-telemetry`는 한 테넌트에 등록된 Collector로부터 `/v1/traces`와 `/v1/logs`의 제한된 protobuf만 받는다. 전용 클라이언트 CA의 mTLS와 Collector 토큰을 모두 요구한다. 등록은 `SOVA_TELEMETRY_PRODUCERS_FILE`, 토큰은 `SOVA_TELEMETRY_COLLECTOR_TOKEN_FILE`, TLS는 `SOVA_TELEMETRY_CERT_FILE`·`SOVA_TELEMETRY_KEY_FILE`·`SOVA_TELEMETRY_CLIENT_CA_FILE`에 등록한다. 별도 수집 역할의 DSN은 `SOVA_WORKLOAD_TELEMETRY_WRITE_DSN_FILE`을 사용한다. 역할 권한은 스키마 적용 후 `grant_workload_telemetry`로 각각 부여한다. 배포에서 수신기 연결은 Collector망으로 제한하고 별도 보존 작업을 운영한다.

`collector_configuration`의 `metrics_backend_endpoint`에는 별도 HTTPS 목적지를 설정할 수 있다. `/secrets/metrics-backend.token`과 `/tls/metrics-ca.pem`, `/tls/metrics-client.pem`, `/tls/metrics-client.key`로 지표 저장소 인증을 분리한다. 운영 이벤트 DB에는 표본 지표를 입력하지 않는다. 실제 Collector가 독립 HTTPS 수신 프로세스에 보낸 이벤트 3개를 PostgreSQL에서 trace와 함께 읽었다. 무인증서·토큰 누락·손상된 protobuf·압축·용량 초과 요청의 거부도 확인했다. 통합 시험 28개가 통과했으며 운영 경보 전달과 외부 지표 저장소의 장기 보존은 남아 있다.

관측 저장 권한은 PostgreSQL 로그인 역할과 테넌트의 등록을 함께 요구한다. 세션의 테넌트 값만 바꿔 다른 테넌트의 관측을 읽거나 추가할 수 없다. 마이그레이션 이후 `grant_workload_telemetry`에서 각 역할의 `tenant_id`를 등록한다. 기존 역할의 권한은 운영자가 의도한 테넌트와 다시 연결한다. 등록 누락은 서비스 미확인으로 보인다.

`sova-service expire-telemetry`는 전용 `SOVA_WORKLOAD_TELEMETRY_RETENTION_DSN_FILE`과 정확한 `--tenant`로 한 번에 제한된 표본만 정리한다. PostgreSQL 시각을 기준으로 24시간이 지나지 않은 행은 권한 계정의 직접 SQL에도 삭제되지 않는다. 수집 계정은 삭제할 수 없으며 정리 계정은 관측을 추가할 수 없다. 계약상 기본 보존 기간은 168시간이며 이 명령은 승인·효과·감사 원장을 사용하지 않는다. 실제 PostgreSQL·Collector 시험 29개에서 경계와 반복 정리를 확인했다.

고정 upstream arm64 Collector에서 출발지와 목적지 각각의 mTLS·토큰·신원과 세 종류의 데이터 전송을 확인했다. 미등록 이벤트와 합성 민감 값을 제거했고, 지표에 trace exemplar가 실리지 않는 것을 확인했다. 단위 및 실제 Collector 시험 13개가 통과했다. 로그는 OTLP 시험 송신자, 추적은 상담 앱 SDK도 사용했다. 집계는 표본 추적에서 생성한다. 고객 로그 보존·장애 경보 배달·완전한 비용 귀속은 별도 인수 항목이다. `spanmetrics`를 포함한 [최소 배포용 빌드](../../deploy/observability/collector/README.md)에서도 동일 시험 13개가 통과했다. [OTel 로그 필드](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/v0.164.0/pkg/ottl/contexts/ottllog/README.md) · [Span Metrics 설정](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/v0.164.0/connector/spanmetricsconnector/README.md)

비용은 같은 app·통화·기간·workload/SLO의 6개 운영비와 3개 이전비(migration/overlap/egress)를 각각 명시해야 한다. 이전비도 scope·입력·관측 시각·만료에 결합한다. authorized quote provider와 출처 인증 경계를 추가했다. 추정 절감액은 비용 한도나 이전 승인으로 쓰지 않는다.

### 실제 공개 단가 수집의 첫 범위

`adapters/aws_public_prices.py`에서 AWS Price List Query API의 정확한 RDS PostgreSQL·Single-AZ·current-generation·region·instance class 프로필을 읽는다. 인증·등록 확인 callback을 외부 경계에서 주입하며, 표준 TLS endpoint와 제한된 timeout/retry·3페이지·페이지당 20개 응답만 허용한다. 같은 SKU의 충돌, 복수 SKU, 조건부/계층/비시간 단가, USD 외 통화, 미래 발행, 불완전 pagination은 거부한다.

응답은 SKU·rate code·catalog version·적용일·관측일·문서 digest·최대 6시간의 유효기간에 결합한다. 정수 시간의 가정을 곱해 `compute` 항목 하나만 만들 수 있다. 누락된 storage/network/backup/operations/shared 항목을 0원으로 채우지 않으며 `CostEstimate` 전체로 승격할 수 없다. CPU credit·할인·세금과 공유 배분도 별도다.

정확한 한 프로필로 실제 API 수집을 확인했지만 전체 사용량·청구·온프레미스 TCO·여러 환경의 비용 비교는 미완료다. 운영자 로컬 인증으로 시험했으며 호스팅된 quote provider의 기업 인가는 별도 연결 대상이다.

AWS는 [Price List](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html)를 정보성 가격 카탈로그로 설명한다. API를 호출하는 endpoint의 리전과 조회 제품의 리전은 구분한다. 이 결과를 실제 청구액이나 지출 상한으로 표시하지 않는다.
## 실제 표본 지표의 별도 저장과 재시작 검증

출발지·목적지의 `GET /health` 200 표본을 실제 OpenTelemetry Collector가 별도 Prometheus 저장소로 보냈다. 저장소를 재시작한 뒤 재시작 전의 동일 시각으로 조회하여 환경별 시계열과 값이 유지되는 것을 확인했다. 인증서가 없거나 허용 SAN이 없는 주체는 TLS에서 거부됐다. 이 구성에서는 운영자가 지정한 단일 테넌트 경계로 인증서를 제한한다. 로그·trace 기반 이벤트는 별도 PostgreSQL에 보존한다.

12월 7일 통합 시험은 29개가 통과했고 전용 PostgreSQL·네트워크를 정리했다. 동시에 실행된 스위트에서 시계 표본 두 개가 DB 연결 시간 초과로 누락되어 해당 실행의 시계 검증은 실패했다. 기존 공식 arm64 이미지에서 Trivy가 HIGH 2개, MEDIUM 4개, UNKNOWN 2개 항목을 보고했다. 고정 소스와 갱신된 모듈로 다시 빌드한 시험 이미지는 같은 데이터베이스에서 발견 항목 0개였다. 이는 해당 스캔의 결과다. 시험 원문은 `local-dev-records/sova-otel-storage-20261207-prom-minimal`, 빌드·스캔은 `local-dev-records/sova-prometheus-20261207`에 보존했다. [실행 구성 및 범위](../../deploy/observability/metrics/README.md)
## Azure의 공개 컴퓨팅 단가

2026년 12월 7일 Microsoft 공개 Retail Prices API에서 Korea Central의 `Standard_D2as_v5` 항목을 조회했다. Linux 계열 기본 시간제 미터를 상품·리전·미터 ID로 고정해, 같은 목록의 Windows·Spot·Low Priority 항목을 사용하지 않는다. 기본 컴퓨팅은 시간당 0.106 USD이며, 730시간 가정은 77.38 USD다. 공개 단가는 견적 입력으로 보존한다. 청구 귀속·데이터 전송·저장·약정·운영 비용은 별도 항목이다. [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices)

보관한 응답은 `direct_cloud_pricing.py --azure <수집한 응답> --azure-observed-at <최초 수집 시각> --out <가격 파일>`로 가져온다. 시각에는 UTC 오프셋을 포함한다. 파일 복사나 수정으로 수집 시각이 갱신되지 않는다. 운영자는 공식 응답과 최초 수집 기록을 함께 보관한다. 미터가 없거나 응답 일부만 확보한 경우 해당 단가는 미확인으로 남긴다. 콘솔은 공개 컴퓨팅 표에서 수집 후 24시간이 지난 값을 과거 기록으로 표시한다. 12월 7일 수집 원문과 정규화 결과는 `local-dev-records/sova-azure-retail-{sample,report}-20261207.json`에 있다.

`direct_cloud_pricing.py --capture-azure <새 원문 파일> --out <새 결과 파일>`은 Microsoft 공개 API에서 등록한 서울 SKU를 인증 없이 조회한다. 호스트·통화·상품 범위를 고정하고 리다이렉트와 여러 페이지에 걸친 응답은 거부한다. 최대 8초와 1MiB를 적용하며 응답을 다 받은 시각과 원문 지문을 기록한다. 12월 12일 00:41 KST 조회한 Azure Korea Central `Standard_D2as_v5` 공개 단가는 시간당 USD 0.106, 730시간의 VM 컴퓨팅 비용은 USD 77.380이었다. 원문 SHA-256은 `13fd5baa2da0a18b1178bbe9e62136ceb3de8609a99088f1e37acfefa564244e`이며 `local-dev-records/sova-public-azure-rate-dec12-6a3vh7`에 원문과 콘솔 입력을 남겼다. 이 값에 디스크·송신·할인·세금은 포함되지 않는다. Azure 계정과 리소스를 사용하지 않았다. [Microsoft 공개 단가 API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices)
### 등록된 워크로드 지표 조회

콘솔의 운영자 읽기 모델에서 `workload_health`와 `prometheus_backend`를 함께 등록한다. `prometheus_backend`에는 승인된 HTTPS `origin`, CA 파일 및 SHA-256, 조회용 클라이언트 인증서·키의 비공개 경로를 둔다. 감사자 API는 고정 Prometheus 조회 경로에서 등록 앱·환경·리소스·배포 지문으로 결속된 `/health` 표본만 읽는다. 현재 응답에서 같은 상태 코드에 여러 시계열이 들어오거나 다른 자원 표지가 섞이면 해당 자원은 조회 미확인으로 둔다.

사설 지표 저장소의 주소까지 고정하려면 `prometheus_backend.network_address`에 운영자가 확인한 숫자 IP를 등록한다. 이 설정의 조회는 해당 IP에만 연결하고, 등록된 HTTPS 이름을 TLS 검증과 HTTP Host에 사용한다. 공인 및 링크 로컬 주소와 리터럴 호스트에 불일치하는 IP는 거부한다. 기존 이름 기반 등록은 계속 사용할 수 있으며 고객의 사설 경로 수락에는 별도 네트워크 근거가 필요하다. DNS에 등록하지 않은 이름의 전용 TLS 수신기에서 실제 mTLS 조회와 Host 일치를 확인했다. 이름이 틀리거나 IP 경계를 넘는 설정은 관측을 반환하지 않았다. 관련 단위 시험 134개와 실제 TLS 전송 시험 1개가 통과했다.

최근 45초 이내의 샘플에서 상태 코드별 누적 표본을 집계한다. 화면은 수집 성공, 표본 없음, 유효 기간 만료, 조회 미확인을 표시한다. 집계 대상은 등록된 상태 확인 경로이며, 사용자 전체 트래픽 지표와 운영 마이그레이션 자격은 별도 근거를 사용한다.

2026년 12월 7일 격리 TLS PostgreSQL과 실제 Collector·Prometheus 사이에서 29개 시험이 통과했다. 감사자 API는 두 환경의 등록 지표를 읽었고, 다른 범위의 표본은 화면에 포함되지 않았다. 재시작 후에도 같은 시점의 표본을 읽었다. 콘솔 시험 103개와 운영 빌드가 통과했다. 원문은 `local-dev-records/sova-otel-storage-20261207-console`에 있다.

### 실제 경보 전달과 콘솔 대조

승인된 테넌트·앱·환경·워크로드·배포 지문으로 Prometheus 경보 규칙을 생성한다. `/health` 상태 확인의 누적 5xx 표본 증가와 수집 스트림 부재를 각각 평가한다. 콘솔은 같은 범위의 최신 평가 지표가 있을 때만 해당 경보를 확인 중, 발생, 해제로 표시한다. 수신이 불분명하거나 등록이 만료되면 결과를 미확인으로 표시한다.

Prometheus가 성공 응답에 `warnings` 또는 `infos`를 함께 반환하면 원본 지표와 경보가 일부 누락됐을 수 있다. 이 경우 해당 워크로드의 숫자와 경보 해제 표시는 보류한다. 같은 시각에 성공한 다른 워크로드의 관측 결과는 표시한다. [Prometheus HTTP 응답 형식](https://prometheus.io/docs/prometheus/latest/querying/api/)

2026년 12월 7일 두 환경의 등록 읽기 모델과 별도로, 격리 네트워크에서 Prometheus → Alertmanager → HTTPS 수신기 전송을 실제 시험했다. 수신기가 첫 발생 통지를 HTTP 503으로 응답하면서 재전송이 일어났고, 두 번째 통지와 해제 통지는 HTTP 204로 기록됐다. 올바르지 않은 송신자와 인증서 없는 요청을 거부했다. Prometheus의 정확한 범위에서 대기·발생 상태를 조회했고, 발생 해제 시 별개의 수집 누락은 확인 중으로 그대로 남았다. 두 구성 요소와 시험 수신기, 전용 브리지를 제거했다.

입력은 시험용 OTLP 표본이고 수신기는 격리된 전용 프로세스다. 실제 운영 담당자 전달·온콜 정책·HA는 아직 실환경 인수 범위다. 원문은 `local-dev-records/sova-alerting-20261207/trial-d`에 있다. [배포 구성](../../deploy/observability/metrics/README.md)

### 대용량 FOCUS 파일 사전 집계

소량 파일의 직접 조회 경로를 유지한다. 대용량은 비공개 파일을 대상으로 `python -m sova.service.focus_billing --registration <등록 파일> --tenant <테넌트> --application <앱> --output <새 집계 파일>`을 실행한다. CSV 등록 필드에 고정한 원본 해시를 읽는 동안 검증한다. 최대 64MiB·25만 행을 스트리밍하며, 출처 계정·기간·통화 및 테넌트와 앱 태그가 일치하는 청구 행만 계산한다. 원본 핀이 불일치하거나 금액·행 ID가 모호하면 집계 파일을 발행하지 않는다.

검증에 성공한 집계는 같은 디렉터리의 소유자 전용 임시 파일에 먼저 기록하고 동기화한다. 전체 내용이 기록된 뒤에만 출력 이름을 생성한다. 같은 이름의 기존 파일이나 심볼릭 링크는 그대로 보존한다. 출력 전에 저장 오류가 나면 집계 이름이 생기지 않는 것을 시험했다.

API 등록에는 `format: focus-projection-v1`, 생성한 집계 파일의 절대경로와 출력한 SHA-256을 넣는다. 원본과 같은 범위·기간·통화·수집 시각·유효기간을 등록한다. 집계에는 원본 해시가 들어가고 응답에는 계정·행·태그가 포함되지 않는다. 집계 파일만 교체하거나 다른 테넌트에 등록하거나 유효기간만 늘리면 미확인으로 표시한다. 집계의 완전 청구·경제성·실행 권한은 계속 미확인이다.

CSV의 압축 원본은 오프라인 집계 입력에 `format: focus-csv-gzip-v1`과 **압축 파일 바이트**의 SHA-256을 지정한다. 같은 명령이 압축·해제 각 64MiB와 최대 25만 행을 검사하고 기존 계정·태그·시간 조건을 적용한다. 압축 원본 해시가 다르거나, 파일이 잘렸거나, 압축 CRC나 행 검증에 실패하면 집계 파일을 발행하지 않는다. API에는 집계 결과를 등록한다. 각 공급자에서 선택 열과 문자열로 변환한 태그를 포함하는 CSV를 준비해야 한다. [AWS 내보내기 파일](https://docs.aws.amazon.com/cur/latest/userguide/dataexports-export-delivery.html) · [BigQuery 내보내기](https://docs.cloud.google.com/bigquery/docs/exporting-data) · [Azure 비용 내보내기](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-improved-exports)

한 전달본이 여러 파일이면 오프라인 집계 입력의 `format`을 `focus-csv-bundle-v1`로 지정한다. `file`과 `file_sha256`은 운영자가 보관한 인덱스 파일과 그 바이트의 해시다. 인덱스는 정수 `version` 1과 `parts`를 갖는다. 각 파트에는 절대경로 `file`, 그 파일의 `file_sha256`, `focus-csv-v1` 또는 `focus-csv-gzip-v1` 형식을 지정한다. 파트는 2–32개이며 같은 컬럼 순서를 사용해야 한다. 귀속 행의 `x_ChargeId`를 전체 파트에서 함께 검사한다. 같은 행 ID가 중복되거나, 한 파트의 해시가 다르거나, 행 ID가 없는 귀속 행을 만나거나, 합계 바이트·행 상한을 넘으면 집계를 내보내지 않는다.

2026-12-07에는 세 공급자 형식의 합성 파일을 각각 12만 행으로 생성해 실제 CLI에서 처리했다. 각 파일의 2만 4천 행이 대상 앱에 귀속됐고 등록된 통화별 합계를 정확히 맞췄다. 원본 읽기·컴파일은 약 3.5–5.0초, 약 600바이트의 집계 조회는 0.8–4.6ms였다. 다른 테넌트의 조회 거부와 합성 원본 제거를 확인했다. 원문 계정의 청구 검증은 별도다. 기록은 `local-dev-records/sova-focus-projection-20261207-b`에 있다.

2026-12-12에는 `dc4e6af`의 같은 CLI에 세 공급자 형식의 합성 Gzip 파일을 각각 12만 행씩 입력했다. 등록한 시간·환경·앱과 맞는 행은 각각 2만 4천 건이었다. 청구 기준과 약정 상각 반영 기준의 입력 합을 각 통화에서 정확히 재현했다. 파일당 5.504–5.694초가 걸렸고 합성 원본은 정리했다. 청구 API를 호출하지 않았다. 원문은 `local-dev-records/sova-focus-gzip-dec12-IhBxD8`이며 보고서 SHA-256은 `7c50f1e09988246a9a395b94ca76f8c634b236356598c3ce58f5eaa3da1c3bf2`다.

`6d8fcca`에서는 공급자 형식마다 CSV·Gzip이 섞인 4만 행 파일 세 개를 같은 전달본으로 집계했다. 공급자별 12만 행 중 2만 4천 행이 대상 범위에 속했고, 5.671–7.827초에 청구 기준과 약정 상각 반영 기준 합계가 각각 일치했다. 마지막 파일의 고정 해시를 틀리게 한 별도 시도는 세 형식 모두 결과 발행을 막았다. 공급자 API를 호출하지 않았으며 임시 입력은 제거했다. 원문은 `local-dev-records/sova-focus-bundle-dec12-7MMWzj`, 보고서 SHA-256은 `22edceacdf21877e88f43c794c32c6b242e190ae8b186f9fb9fbca2bf35c568d`다.

2026-12-12에는 이전 개인 GCP 시험에서 사용한 프로젝트의 활성 상태와 결제 연결을 읽기 전용으로 확인했다. 그 프로젝트에서 조회 가능한 BigQuery 데이터셋은 0개였다. 다른 프로젝트에 위치하거나 현재 신원에 보이지 않는 내보내기는 확인 범위 밖이다. SQL 실행·청구액 조회·데이터셋 생성은 없었다. 이 환경의 귀속 비용은 미확인으로 유지한다. 원문은 `local-dev-records/sova-gcp-billing-metadata-dec12-jHVrMd`이며 보고서 SHA-256은 `a796eeb852fd5cb7919764032a0c72a18ddda6849cda37b4ab8d1a7e3dec3afc`다. [Google Cloud 결제 상태](https://docs.cloud.google.com/billing/docs/how-to/verify-billing-enabled) · [FOCUS 내보내기 위치](https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/focus-export)

### 실제 앱 DB 연결 실패에서 복구 경보까지

전용 TLS PostgreSQL에서 상담 앱 로그인에만 `NOLOGIN`을 적용했다. 앱의 실제 `/health` 처리 결과는 200 → 503 5회 → 로그인 복원 뒤 200이었다. FastAPI 내부 HTTP 시험 클라이언트가 생성한 정상 OpenTelemetry SDK span을 고정 Collector에 인증서와 토큰으로 보냈다. Collector가 같은 앱·환경·배포 지문의 지표를 만들고, Prometheus는 등록된 워크로드의 경보로 평가했다.

수신기가 첫 전달에 503을 응답하자 Alertmanager가 다시 보내 204를 받았다. 이전 5xx 표본이 경보 평가 창에서 빠진 뒤에는 복구를 204로 전달했다. 조회 전용 API에서 발생과 해제를 확인했으며 수집기 인증과 조회 권한의 교차 사용은 거부됐다. 전용 네트워크·DB·관측 컨테이너를 제거했다. 코드가 만든 내부 HTTP 요청과 로컬 사설 수신기를 사용했으며 운영 호출 알림 경로의 전달 확인은 별도다. 첫 실행은 경보 동작이 맞았지만 DB 시계 확인을 통과하지 못했다. 별도 반복에서 동일한 전달·재전송·해제 동작과 시계·자원 정리를 모두 확인했다. 반복 실행 원문은 `local-dev-records/sova-alerting-20261207/actual-f`에 있다.


### 같은 시각에 관측한 출발지와 목적지

출발지와 목적지에 서로 다른 DB 로그인과 OpenTelemetry 발행 자격을 등록했다. 출발지의 DB 로그인만 끊자 실제 상담 앱에서 HTTP 503이 나왔고 같은 조회 시각의 목적지에는 HTTP 200 표본만 있었다. 동일 사설 Prometheus에서 제품의 조회 코드를 실행했으며, 다른 환경의 토큰을 사용한 수집 요청은 거부됐다. Alertmanager의 최초 전달 실패(503), 재전송 성공(204), 해제 성공(204)도 같은 시험에서 관측했다.

시험은 로컬의 전용 arm64 환경에서 통과했다. 시계 허용 범위와 DB·수집망·컨테이너 제거를 확인했다. 고객 클라우드 간 전송 지연과 운영 온콜 도착 여부는 별도 시험 항목이다. 실행 로그는 `local-dev-records/sova-paired-observer-20261207-PKX5ss/pair`에 있다. 결과 요약의 SHA-256은 `c9038d2247d5ee30782556ec25b5d298893a8f01579c313dd529f1a11e843896`이다.


### 상담 앱의 첨부 가용성 경보

첨부 파일을 읽을 때 저장소 파일이 일시적으로 없으면 고정된 HTTP 503 응답을 보낸다. 상태 확인 경로는 독립적으로 평가한다. Collector는 운영 등록에 허용된 고정 첨부 경로 템플릿만 집계하고, 경보는 테넌트·앱·환경·자원·배포에 결속한다.

실제 TLS PostgreSQL과 상담 앱에서 파일을 잠시 격리하고 다시 복구했다. 첨부 요청은 200 → 503 5회 → 200이었고 같은 시각의 상태 확인은 계속 200이었다. 실제 Collector·Prometheus·Alertmanager가 전용 mTLS 수신기에 최초 실패, 재전송 성공, 해제 성공을 전달했다. 첫 실행에서 배달 허용 목록에 첨부 경보가 빠진 것을 발견했다. 허용 목록을 갱신한 반복 실행은 조회·배달·시계·정리를 통과했다. 원문은 `local-dev-records/sova-20261207-qualification-followups/attachment-alert`에 있다.

2026-12-12에는 `b95518a`의 TLS PostgreSQL과 전용 관측 스택으로 DB 인증 실패와 첨부 읽기 실패 두 경로를 각각 재검증했다. 양쪽에서 앱 응답 200 → 503 다섯 건 → 200과 경보 수신 503 → 재전송 204 → 해제 204를 관측했다. DB 경로는 같은 조회 시각에 목적지 상태를 대조했다. 두 경로 모두 시험 컨테이너·네트워크·DB를 정리했고 시계 검사를 통과했다. 원문은 `local-dev-records/sova-alert-delivery-dec12-x8JVun`이며 실행 보고서 SHA-256은 `14a875c3314ad1beaf933db124a3f00cbd8dc88a4321927d3751911bcf042ddd`이다.


### 등록 자격 교체와 회수

상담 앱은 등록된 HTTPS 목적지에만 OTLP를 보내며 앱 재시작 없이 소유자 전용 파일에서 현재 토큰을 읽는다. 자격 파일이 없거나 권한·형식이 잘못되면 전송을 보류한다. 환경 프록시와 리다이렉트는 사용하지 않는다.

전용 mTLS Collector에서 이전 토큰과 새 토큰을 잠시 함께 허용하고 앱 파일을 교체한 뒤 이전 토큰을 회수했다. Collector 설정을 반영하기 위해 시험 컨테이너는 고정 주소에서 두 번 재시작했다. 이전 토큰은 전환 중 200, 회수 뒤 401을 받았다. 새 토큰은 등록된 리스너에서 200, 다른 환경 리스너에서는 401이었다. 상담 앱은 재시작 없이 실제 요청으로 준비·장애·복구 이벤트 3개와 추적 5개를 전달했다. 시계와 시험 자원 정리도 통과했다. 원문은 `local-dev-records/sova-20261207-browser-and-collector/collector-rotation`에 있다. 운영 Collector의 다중 인스턴스 교체와 교체 중 손실량은 별도 인수 대상이다.

Prometheus 조회기는 권한과 크기를 확인한 열린 파일에서만 클라이언트 인증서와 키를 읽는다. 소유자 외 읽기 권한이나 심볼릭 링크가 있으면 접속을 보류한다. 실제 전용 Collector·Prometheus로 양쪽 환경의 표본 두 건을 조회했고 재시작 후 같은 시각의 두 표본도 그대로 읽었다. 단위 시험 7개와 실제 통합 시험 1개를 통과했다. 원문은 `local-dev-records/sova-prometheus-private-client-20261208-QI1xkm`에 있다.

### 비용 화면의 통화·귀속 검증

`8997889`의 `--suite history`는 실제 Keycloak PKCE 로그인, Chromium, TLS PostgreSQL과 콘솔 API를 연결했다. 합성 FOCUS 데이터에서 AWS의 청구액 USD 12.50과 상각 반영 USD 10.00, Google Cloud의 청구액 KRW 12,400과 상각 반영 KRW 10,700을 각각 표시했다. 선택한 앱에 귀속된 항목이 없는 Azure 행은 미확인으로 표시했고 금액을 반환하지 않았다. 다른 앱의 값과 계정 식별자도 조회 결과에 없었다.

변경 이력과 서명 근거는 HTTP 200으로 조회됐다. 로그아웃 뒤 화면과 토큰이 남지 않았으며 브라우저 오류 0건, DB·Keycloak·네트워크 정리를 확인했다. 실제 공급자의 청구서 조회와 비용 절감 자격은 별도다. 원문은 `local-dev-records/sova-billing-browser-dec12-qzoqAu/qualification`이며 요약 SHA-256은 `30f5c0ab4a8e91ac4d9da332dcb5d0745ec6e28baa311831e556b77365085bbb`다.

### 공급자별 공개 단가 수집 시각

`481670f`에서 공개 단가 파일에 공급자별 수집 시각을 추가했다. 24시간이 지나면 그 단가만 과거 기록으로 표시한다. 기존 버전 1 파일은 공통 시각을 사용한다. 미래 날짜나 전체 최솟값과 행의 시각이 맞지 않는 파일은 단가를 미확인으로 표시한다. 다른 관측 결과는 계속 조회된다. 실제 운영 청구액은 별도의 FOCUS 출처와 등록 범위로 표시한다.

실제 Chromium·Keycloak·TLS PostgreSQL을 연결한 콘솔에서 합성 AWS 단가를 최신 기록으로, 이틀 전 Azure 단가를 과거 기록으로 표시했다. 화면의 시각을 API 값과 대조하고 고정한 소스와 콘솔 빌드 지문을 검증했다. 별도로 보관한 Azure 공개 API 원문은 버전 2로 가져온 뒤 기존 단가·수집 시각·원본 SHA-256과 일치했다. 브라우저와 DB·인증 서버·네트워크를 정리했다. 원문은 `local-dev-records/sova-attachment-replay-dec12-1bN3EP/browser-rates`이며 실행 보고서 SHA-256은 `19b865620d1676776786f5c536b598d145bbec6bbc06cca4afec624778a5e49b`, 화면 SHA-256은 `d92d214216d36d1d10b531b0f7a67916ddfbcdac0d99d2b56f6c4dc4587e97af`다.

### Collector 자격 회수와 관측 저장 재검증

`2102494`에서 실제 mTLS Collector, Prometheus와 TLS PostgreSQL을 연결했다. 두 환경의 Prometheus 표본은 재시작 전후 같은 조회 시각에서 일치했다. 출발지 앱의 준비·저하·회복 기록 세 건은 PostgreSQL에서 각각 해당 추적과 일치했고, 목적지 기록 한 건은 별도 범위로 읽었다. 입력에는 시험용 데이터와 통제된 상태 변경을 사용했다.

자격 교체 중에는 기존 자격으로 HTTP 200을 받았다. 회수 뒤에는 HTTP 401이었고 새 자격을 다른 환경 수신기에 보냈을 때도 401이었다. 상담 앱 프로세스는 유지했고 Collector만 두 차례 재시작했다. 시험 2개, PostgreSQL 시계, 전용 컨테이너·볼륨 정리를 확인했다. 원문은 `local-dev-records/sova-collector-persistence-dec12-SKTdFU/qualification`이다. 저장 관측의 SHA-256은 `25dc023a1ad2ad23b0e40aa9c43ff36213b65229f065b5171da2248546c6a4aa`다.

### 수집 자격과 조회 시간의 경계

`9e9eda9`에서 OTLP 시각을 정수 나노초로 비교한다. 자격 만료 직전의 로그와 추적은 사용할 수 있고, 만료 시각에 이른 표본은 두 신호에서 모두 거부한다. 표본 조회는 등록된 시작·종료 조건을 같은 방식으로 계산한다. 반올림으로 실제 운영 창 밖의 표본이 안으로 들어오는 것을 방지한다.

시각과 수집 정책 단위 시험 35개가 통과했다. 정확한 양쪽 경계의 네 표본을 실제 TLS PostgreSQL에 적재한 시험도 통과했다. 해당 시험은 소스를 고정한 `77731ea` 종합 회귀에 포함됐다. [통합 검증 기록](../development/six-theme-qualification-2026-12-07.md)

같은 소스 검사와 Azure 관측 변경을 포함한 `77731ea`에서 실제 Collector·Prometheus와 TLS PostgreSQL 시험 두 개를 다시 통과했다. 저장 재시작과 발행자 자격 교체·회수의 회귀를 확인했다. 외부 클라우드 청구와 동일 고객 운영 경로는 별도 인수다. 원문은 `local-dev-records/sova-collector-freshness-dec12-zPHy6I/qualification`, 실행 보고서 SHA-256은 `9f80f6d4154595639812a5068782d51e0030e0d64fd4191d0241df35c779b9c6`다.
