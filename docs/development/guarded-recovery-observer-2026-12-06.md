# Kubernetes에서 독립 복구 증거 발행

복구 작업자의 프로세스가 종료됐더라도 PostgreSQL에 전달된 명령은 이어질 수 있다. 독립 관측자는 이전 작업과 실행권을 제어 DB에서 읽고, 작업자 종료와 두 PostgreSQL 변경 경로의 상태를 확인한다. 조건을 충족하면 별도 키로 증거를 서명한다. 복구 작업자는 이 증거로 기존 효과를 읽어 확인하고, 이후 단계의 변경 승인과 게이트를 다시 검증한다. [기존 복구 서비스](physical-recovery-service-2026-12-06.md)

## 판정과 동작

| 확인 항목 | 충족 조건 |
| --- | --- |
| 이전 실행권 | 제어 DB 시각으로 만료됐고, 승인된 복구 작업에 속하는 단일 미확정 효과가 존재한다. |
| 작업자 종료 | 이전 작업자의 Pod 이름·UID·컨테이너가 일치한다. kubelet이 자동 재시작 없는 해당 컨테이너의 실제 종료를 기록했다. 조회 실패, 다른 UID, Pod 삭제, 노드 단절에 따른 추정은 증거로 쓰지 않는다. |
| 원격 작업 정지 | 승격을 요청한 PostgreSQL 세션과 경로를 바꾼 트랜잭션이 각각 자문 잠금을 잡고 실제 변경을 수행한다. 관측자는 두 PostgreSQL에서 같은 잠금을 얻고 승격의 시스템 ID·타임라인·WAL을 확인한다. 경로 변경이 미확정인 경우에는 승인된 대상과 경로 버전도 대조한다. |
| 증거 발행 | 실행권과 효과가 관측 도중 바뀌지 않았고, 고정한 독립 서명 키가 등록돼 있어야 한다. 최대 2분 동안 유효한 서명과 원문을 저장한다. |

승격이 완료되지 않았거나 경로 상태를 확정할 수 없을 때에는 보류를 유지한다. 읽기 전용 복구 실행권은 이전 명령을 재실행할 수 없다. 작업자의 완료 판단은 기존 승인, 보안 보류, 서명 검증과 실제 HTTPS 경로 확인을 사용한다.

## 배포 계약

- 전용 네임스페이스에 [관측자 Deployment와 RBAC](../../deploy/kubernetes/physical-recovery-observer.yaml), [작업별 Job](../../deploy/kubernetes/physical-recovery-worker-job.yaml)을 배치한다. 양쪽 이미지 참조를 검증한 digest로 고정한다. 원본 작업자 Pod의 종료 상태를 읽을 때까지 Job과 Pod를 보존한다. 승인된 작업이 끝나면 작업자 Job은 SQS 완료 응답을 확인한 뒤 종료한다.
- 두 Secret에 동일한 `registration.json`을 제공하고 `sova-physical-configuration`의 `registration-sha256`에 원본 바이트 해시를 고정한다. JSON에는 `settlement_issuer`, `settlement_public_key`, `worker_namespace`, `worker_container`, `ledger_endpoint_sha256`, `standby_endpoint_sha256`을 추가한다. 두 DB 지문은 `endpoint_fingerprint()`가 실제 연결의 호스트, 명시 IP, 포트, DB 이름, CA 파일 SHA-256을 조합해 만든다. 작업자와 관측자의 등록은 같은 PostgreSQL 세션 경계에 연결돼야 한다. 트랜잭션 풀러는 이 경로에 두지 않는다.
- 작업자 Secret에는 작업용 DB 연결과 기존 HTTPS 읽기 자격만 넣고, 관측자 Secret에는 `observer-ledger-dsn`, `observer-standby-dsn`, `signing-key`, DSN에서 참조한 CA와 TLS 파일을 제공한다. 키는 Ed25519 비공개 키 원본을 16진수로 인코딩한 값이다. `settlement-key-id`는 별도 독립 검증자 등록과 일치해야 한다. 제공한 init 컨테이너가 Secret을 메모리 볼륨으로 옮겨 실행 UID 소유의 `0600` 파일로 만든다.
- 제어 DB 마이그레이션에서 `SOVA_RECOVERY_OBSERVER_ROLE`을 지정해 별도 DB 역할에 필요한 조회와 증거 삽입을 부여한다. 대상 DB 역할에는 `pg_control_system()`과 `pg_control_checkpoint()` 실행만 추가한다. 관측자는 승격, 경로 변경, 실행권 갱신, 검증자 등록을 할 수 없다. AWS SQS 자격은 작업자에만 제공한다.
- 관측자 Pod의 서비스 계정은 자기 네임스페이스의 `pods/get`만 받는다. 운영 네트워크는 관측자의 Kubernetes API와 등록한 PostgreSQL 연결을 허용한다. `/readyz`와 `/healthz`는 프로세스 루프백에 둔다. `Settlement observation paused`는 근거를 만들 수 없는 상태를 기록하며, 승인 또는 복구 완료 신호로 쓰지 않는다.

## 서비스 이미지의 패키지 정리

서비스가 시작된 뒤 사용할 일이 없는 데비안 운영 도구 11개를 설치 패키지 목록에서 실제로 제거했다. 동일한 Trivy DB로 재검사했을 때 데비안 패키지 수는 87개에서 76개, HIGH 항목은 47개에서 14개, MEDIUM 항목은 62개에서 53개로 줄었다. HIGH에 해당하는 취약점 ID는 11개이고, 검사 DB에 해당 항목의 수정 버전이 기재돼 있지 않았다. CRITICAL 및 Python 패키지 탐지 항목은 0개였다.

ARM64 이미지 `sha256:131810ea8773284ce171b9b0ee784bff3cc6ab835306260ddc38fbc6085ee44b`에서 설치 파일 483개를 Sova `6c36991`와 고정 Security 소스와 대조했다. 관측·복구·기존 작업자의 잘못된 시작 입력 10개를 차단했다. 원본 스캔 보고서 SHA-256은 `f7877d56ff42884ee53660ecc1f76cf574853a020f042ba9a3648d2fda0fa718`이다.

## 검증 기록

2026-12-06 KST에 개인 Mac의 ARM64 kind에서 패키징한 관측자 Deployment와 TLS PostgreSQL을 실행했다. 이전 작업자 Pod의 승격 요청은 실제로 반영됐고, 응답이 원장에 기록되지 않은 상태를 구성했다. 이전 실행권이 만료되어도 작업자가 살아 있는 동안 서명이나 복구 실행권이 발급되지 않았다. 정확한 Pod 종료가 관측된 뒤 관측자가 서명한 기록이 PostgreSQL에 저장됐고, 소비자가 서명을 검증해 읽기 전용 복구 실행권을 얻었다. 이 시험의 완료 범위는 단일 PostgreSQL 승격이다. SQS 전달, 경로 변경과 승격을 묶은 전체 흐름, 고객 환경 배포는 여기서 검증하지 않았다.

| 시험 | 확인 결과 | 결과 파일 SHA-256 |
| --- | --- | --- |
| 실제 kind·TLS PostgreSQL 승격과 관측 | 관측자 Ready, 작업자 실행 중 미확정 유지, 실제 승격, 독립 서명 검증, 읽기 전용 실행권 발급, 시험 네임스페이스 정리 | `b406bab0c37ed2796dc6e00e9709357d3b8e59d3b0a5060bef8e0d1bbed0119a` |
| 실제 Kubernetes 종료 및 권한 | 정확한 UID의 종료 상태만 채택하고 실행 중·다른 UID·삭제 상태에서는 증거를 발급하지 않았다. 관측자는 자기 네임스페이스의 Pod 조회만 가능했다. 관측자 Deployment와 작업자 Job 전체를 서버에서 드라이런했다. | `cd215ec2513a8b3fcdc986ffc808092d4d3798d1aac33d4b0e1a787348abc461` |
| 별도 TLS PostgreSQL 통합 시험 | 118개 통과. 승격 세션 잠금, 경로 트랜잭션 잠금, 관측자 DB 역할 분리 포함 | `fb83b475af118b63fd4de9ed2346ca391786c32b79d245f91595b6e9cfd585b5` |

전체 단위 시험 1,671개와 ARM64 이미지 CLI 검증 10개도 통과했다. 원본 출력과 임시 환경 재현 스크립트는 로컬 작업공간의 `local-dev-records/`에 보존했다.

이어 진행한 [복구 전달·승격·트래픽 전환 통합 검증](physical-recovery-chain-2026-12-06.md)은 SQS 에뮬레이터를 포함해 실제 PostgreSQL, Kubernetes 작업자와 HTTPS 진입점을 한 실행으로 검증했다.
