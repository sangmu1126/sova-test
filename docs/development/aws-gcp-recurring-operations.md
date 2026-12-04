# AWS·GCP 주기 관측, 장애 경보, 비용 귀속

## 주기 관측

기존 [AWS·GCP 횡단 관측과 비용](aws-gcp-observability-cost.md) 화면에서 보호된 HTTPS 앱의 주기 관측 상태와 장애 이력을 읽는다. 운영자가 연결한 두 루프백 포트에 각각 CA·DNS 이름·앱·배포 지문을 등록한다. 수집기는 인증 터널을 통해 `GET /healthz`만 호출한다. 외부 URL, 리다이렉트, 앱에 대한 쓰기 작업은 다루지 않는다. 상태 코드, 앱 신원, 연결 오류를 구분한다.

| 관측 | 콘솔 동작 |
| --- | --- |
| 성공 | 정상 표시 |
| 연속 실패 1~2회 | 이상 관찰 중 |
| 연속 실패 3회 | 해당 환경의 장애 경보를 한 번 기록 |
| 경보 이후 연속 성공 2회 | 복구 확인, 기존 경보 기록 보존 |
| 등록 간격의 3배 동안 새 기록 없음 | 현재 상태 미확인, 마지막 장애·복구 이력 유지 |

상태 파일은 운영자 전용 파일에 원자적으로 기록한다. 단일 수집기 잠금과 동일 구성의 상태 복구로 재기동 시 동일 경보를 중복 기록하지 않는다. 수집기 정지 또는 장시간 간격이 생기면 다음 과거 표본을 연속 실패·복구 횟수에 더하지 않는다. 연결 실패는 현재 관측 경로가 응답하지 않았다는 증거다. 앱 경로와 터널 장애까지 원인을 자동 확정하지 않는다. 이 경보는 콘솔 내 표시이며 외부 알림 전달과 자동 이전 승인에 연결하지 않는다.

## 비용 귀속

같은 시험의 UTC 사용 기간과 실행 ID를 기준으로 AWS Cost Explorer에서 `sova-qualification` 태그 상태와 해당 비용을 확인한다. 태그가 비활성이면 금액 조회에 들어가지 않는다. GCP는 지정한 상세 청구 내보내기 테이블의 일반 사용 비용을 읽는다. 테이블이 등록되지 않으면 같은 개인 프로젝트에서 연결 전제만 조회한다. 귀속되는 USD 사용 행이 수신되면 잠정 금액으로 표시한다. 크레딧·세금·미귀속 비용 및 전체 청구액은 별도다.

별도로 기존 공식 공개 컴퓨팅 단가를 표시한다. 관측·공개 단가·청구 귀속은 독립 파일에 연결되므로 한 출처가 누락되어도 다른 자료는 볼 수 있다.

- AWS에서는 `sova-qualification` 태그가 비활성 상태로 확인됐다. 태그 활성화는 같은 키를 가진 값 전체에 영향을 주고 반영 지연이 있으므로 이번 읽기 전용 확인은 상태를 바꾸지 않는다. [AWS 비용 배분 태그](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/activating-tags.html)
- GCP에서는 시험 프로젝트에서 해당 계정으로 조회되는 BigQuery 데이터세트가 0개였다. 다른 프로젝트로 내보낸 청구까지 부재라고 판정하지 않는다. [GCP 청구 데이터 내보내기](https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery)

## 실행과 설정

- 로컬 운영 검증은 저장소 루트에서 `PYTHONPATH=src:tests:infra/personal-journey python tests/qualification_direct_cloud_operations.py <새 비공개 폴더>`로 실행한다.
- 실제 개인 클라우드 시험은 [직접 이전 실행 명령](aws-gcp-direct-qualification.md)에 `--observe-periodic`을 넣는다. 시험은 앱 두 곳의 인증된 TLS 상태를 연속 두 번 확인하고, 이전·복귀 중에도 관측하며, 종료 시 수집기와 자원을 정리한다.
- 지속 수집은 운영자가 이미 연결한 두 엔드포인트에 `PYTHONPATH=src:infra/personal-journey python infra/personal-journey/run_direct_cloud_probes.py --config <비공개 구성> --state-dir <비공개 폴더>`를 실행한다. 구성의 만료 시각까지 동작한다. 별도의 플랫폼 서비스 배포는 필요하다.
- 귀속 조회는 동일 프로젝트를 `SOVA_GCP_TRIAL_PROJECT`에 지정한 후 `PYTHONPATH=src:infra/personal-journey python infra/personal-journey/collect_direct_cloud_billing.py --trial <시험 폴더> --out <비공개 청구 파일>`로 실행한다.

기존 GCP 상세 청구 내보내기를 읽도록 승인된 경우 위 조회에 `--gcp-export-table <project.dataset.gcp_billing_export_resource_v1_…>`를 추가한다. SQL은 시험 프로젝트·UTC 사용 기간·실행 라벨을 별도 파라미터로 전달하며 최대 스캔 허용량은 64 MiB다. 출처 확인이 안 된 응답, 매칭 행이 없는 응답, 잠정 0원은 미확인으로 표시한다. 조회는 이번 시험에서 내보내기 테이블이 확인되지 않아 실행하지 않았다. [GCP 상세 비용 스키마](https://docs.cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/detailed-usage) · [BigQuery 명령 참조](https://docs.cloud.google.com/bigquery/docs/reference/bq-cli-reference)

기존 운영자 측 앱 관측 설정에서 `cross_cloud`에 아래 선택 키를 붙인다. 같은 tenant·application·run과 수집기 구성 원문의 SHA-256을 사용한다.

```json
{
  "periodic": {
    "file": "/private/path/to/probe-status.json",
    "profile_sha256": "<수집기 구성 JSON의 SHA-256>"
  },
  "billing_file": "/private/path/to/billing-attribution.json"
}
```

## 검증

두 실제 루프백 HTTPS 서버의 응답을 사용해 정상, AWS 503, 이상 관찰, 경보, 수집기 재시작, AWS 복구, 수집 중단을 순서대로 확인했다. AWS 경보 동안 GCP는 정상 상태였다. 재시작 이후 새 표본을 읽어 기존 경보가 하나만 유지됐음을 확인했다. 수집을 종료하면 양쪽 현재 상태가 미확인으로 바뀌고 과거 장애·복구가 보존된다.

2026-12-04 개인 AWS·GCP 시험에서는 5초 간격으로 양쪽 TLS 상태를 연속 두 번 확인했다. 두 번째 확인으로부터 45.10초 뒤에도 양쪽 상태를 기록했다. 같은 실행의 AWS→GCP 이전과 AWS 복귀는 효과 15건·HTTP 업무 검사 5건을 통과했고, 수집기는 정상 종료했다. 장애 및 복구 이력은 로컬 TLS 시험으로 검증했다.

같은 실환경 실행의 비용 귀속 조회에서도 AWS 태그 비활성과 GCP 데이터세트 미확인을 기록했다. 18:59 KST 종료 후 별도 인벤토리에서 이 실행의 AWS·GCP 자원은 각각 0개였고 임시 AWS IAM 서비스 역할도 삭제됐다. 백엔드 회귀 64건과 콘솔 단위 시험 88건을 통과했다.

같은 실행의 상태·비용 파일을 앱 범위 API에서 함께 읽고 Chrome의 실제 컴포넌트에 표시했다. 수집 종료 이후의 양쪽 현재 상태는 미확인, AWS·GCP 귀속 금액도 미확인이었다. 시험용 감사자에서 다른 테넌트 403 및 미등록 앱 404를 확인했다.
