# AWS·GCP 횡단 관측과 비용

## 수집과 콘솔

개인 AWS↔GCP 주문 앱 시험에 `--measure`를 추가했다. 시험 제어기가 양쪽 HTTPS 상태 URL을 번갈아 12회 호출한다. 그 뒤 고정 진입점의 실제 주문 요청이 출발지, 전환 목적지, 복귀 원본 중 어디에 전달됐는지 수집한다. SDK의 HTTP 클라이언트 span은 환경·단계·고정 경로·응답 상태를 갖는다. URL 질의, 헤더, 본문, 예외 문구는 수집하지 않는다.

응답 p95는 HTTP 응답의 왕복 관측값이고, 실패율은 동일 상태 확인의 5xx 및 연결 실패를 합산한 값이다. 앱 내부 처리 시간과 터널 지연은 이 측정에서 분리되지 않는다. 저장된 값의 5분 유효 기간이 지나면 과거 기록으로 표시한다. 상태 표본과 주문의 단계별 요청 수를 분리해 보여준다.

기존 `실측·비용` 화면과 감사 조회 권한을 재사용했다. 읽기 모델은 인가된 tenant/app, 작업 ID, 운영자 파일 경로를 결속한다. 파일 손상, 범위 불일치, 표본 수량 불일치는 해당 관측을 미확인으로 표시한다. 관측과 가격 중 한 쪽이 누락되어도 유효한 다른 쪽은 조회할 수 있다.

## 비용

AWS Price List API에서 서울 Linux Shared `t3.small` 온디맨드 단가를 조회했다. Google Cloud 공식 E2 가격표에서 **Seoul (asia-northeast3)** 선택과 기본 USD 모델을 확인하고 `e2-small` 단가를 캡처했다. 원본 SHA-256과 조회 시각을 함께 보존한다. [AWS 가격 API](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/price-changes.html) · [GCP E2 가격표](https://cloud.google.com/products/compute/pricing/general-purpose#e2-shared-core-machine-types)

| VM | 시간당 USD | 730시간 컴퓨팅 USD |
| --- | ---: | ---: |
| AWS EC2 서울 t3.small | 0.026 | 18.98 |
| GCP Compute Engine 서울 e2-small | 0.02149143 | 15.69 |

두 수치는 VM 한 대의 기본 컴퓨팅 단가다. CPU 제공 방식이 다르고 디스크·전송·공인 IP·이중 운영·할인·세금·운영비가 별도여서 전체 비용 비교나 배치 추천에는 사용하지 않는다. 실제 시험의 AWS 비용 귀속 태그는 비활성이었다. 현재 GCP 시험 프로젝트에서 해당 계정에 보이는 BigQuery 데이터세트는 0개였다. 양쪽 실제 시험 청구 합계는 미확인이다. [AWS Cost Explorer](https://docs.aws.amazon.com/cost-management/latest/userguide/ce-what-is.html) · [GCP 청구 내보내기](https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery)

## 연결 방법

1. [AWS↔GCP 시험 실행 절차](aws-gcp-direct-qualification.md)에 `--measure`를 추가한다. 시험은 기존 개인 계정 범위, 임시 환경, 실행 종료·리소스 정리 절차를 사용한다.
2. 공개 가격 원문을 각각 준비하고 `PYTHONPATH=src python infra/personal-journey/direct_cloud_pricing.py --aws <AWS Price List JSON> --aws-observed-at <최초 수집 시각> --gcp <선택한 표 JSON> --out <새 비공개 결과 파일>`로 정규화한다. AWS 수집 시각에는 UTC 오프셋을 포함한다. GCP 원문은 최종 페이지 URL, 수집 UTC 시각(`retrieved_at`), 지역 문자열(`region`), 표 헤더 배열(`heading`), e2-small 행 배열(`values`)을 보존한다. 운영자가 공식 출처와 수집 기록을 확인하고 보관한다. 버전 2는 공급자마다 수집 시각과 원본 지문을 보존한다. 파일 전체의 시각은 최솟값을 유지하며 화면에서는 공급자별 시각으로 24시간 기준을 적용한다. 버전 1은 기존 파일의 공통 수집 시각을 각 행에 표시한다.
3. 등록한 동일 앱의 운영자 측 측정 설정에 선택적으로 `cross_cloud`를 넣는다. 기존 `health`, `cost` 키는 원래 동작을 위해 그대로 둘 수 있다. 파일은 해당 운영자가 읽을 수 있는 비공개 파일로 둔다.

```json
{
  "run_id": "trial-run-id",
  "monitoring_file": "/private/path/to/monitoring.json",
  "pricing_file": "/private/path/to/compute-rates.json"
}
```

공개 단가는 24시간 동안 최신 기록으로 표시한다. 이번 구현의 대상은 경로 시험 중 수집한 HTTP 표본과 공개 VM 단가다. 운영 앱 내부의 장기 지표·로그·추적 수집은 후속 검증 범위다. 주기 상태·콘솔 경보·청구 귀속 연결의 후속 작업은 [주기 관측과 비용 귀속](aws-gcp-recurring-operations.md)에 기록한다.

## 2026-12-04 실검증

개인 서울 EC2와 Compute Engine의 HTTPS 상태 요청을 12회씩 수집했다. AWS→GCP 이전 및 AWS 복귀 한 실행에서 실제 주문 요청 5건의 경로를 확인했다. OpenTelemetry의 수집 시도 29건과 종료 span 29건이 일치했다.

| 상태 URL 표본 | 응답 | 5xx·연결 실패 | p95 |
| --- | ---: | ---: | ---: |
| AWS EC2 | 12/12 | 0 | 153.393ms |
| GCP Compute Engine | 12/12 | 0 | 305.886ms |

주문 요청 경로는 AWS 2건 → GCP 2건 → AWS 1건이었다. 쓰기 중지 시작부터 경로 확인까지는 이전 9.972초, 복귀 13.593초였다. 이 수치는 Mac 제어기에서 인증 터널을 거친 소량 표본이다.

실제 기록 파일을 기존 API의 앱·테넌트 조회 경계로 읽고 React 컴포넌트를 Chrome에서 렌더링했다. 콘솔에 양쪽 12건, 주문 경로 세 단계, AWS $18.98와 GCP $15.69가 표시됐다. API 검사는 시험용 감사자와 등록 참조를 사용했으며 다른 테넌트 403 및 미등록 앱 404를 확인했다. 로컬의 별도 PostgreSQL·HTTPS 양방향 시험, 백엔드 회귀 70건과 콘솔 단위 시험 87건도 통과했다.

첫 정리에서 AWS API 오류가 발생해 같은 실행 ID로 다시 정리했다. 18:36:17 KST에 AWS·GCP 시험 자원과 임시 AWS IAM 역할 부재를 확인했다.
