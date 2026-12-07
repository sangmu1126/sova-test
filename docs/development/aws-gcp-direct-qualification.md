# AWS↔GCP 직접 이전 검증

## 1. 첫 지원 프로필

AWS 서울 EC2와 GCP 서울 Compute Engine에서 동일한 주문 앱 소스와 PostgreSQL 17을 실행한다. 각 방향을 새 시험 ID와 독립 DB 두 개로 검증한다. AWS→GCP와 GCP→AWS는 모두 목적지에서 신규 주문을 만든 뒤 출발지로 복귀한다.

기존 GCE→개인 RKE2 시험에서 확인한 PostgreSQL 이전 어댑터, 업무 데이터와 시퀀스 대조, HTTPS 요청과 경로 되읽기를 재사용한다. 두 VM은 동일 소스 번들을 같은 방식으로 배포한다. 최초 시험은 전체 복사 중 쓰기를 정지하는 경로다. 운영 제어면 승인, 무중단 자격, 외부 사용자 진입점은 별도 검증으로 다룬다.

| 방향 | 이전 전 | 목적지 전환 직후 | 복귀 후 |
| --- | --- | --- | --- |
| AWS→GCP→AWS | AWS에서 주문 생성 및 중복 요청 재현 | GCP에서 기존 주문 조회, 신규 주문 생성 | AWS에서 GCP 신규 주문 조회 |
| GCP→AWS→GCP | 새 GCP DB에서 주문 생성 및 중복 요청 재현 | AWS에서 기존 주문 조회, 신규 주문 생성 | GCP에서 AWS 신규 주문 조회 |

## 2. 실행과 통과 조건

1. 계정·프로젝트를 읽기 전용으로 확인한다. 개인 환경 한 쌍을 실행 ID와 결속한다. 시험 전용 디스크, VM, 접근 경로만 사용한다. DB·앱 서비스는 루프백에서만 수신하고, SSH는 AWS EC2 Instance Connect Endpoint 및 GCP IAP를 통해 연결한다.
2. 인스턴스 신원, SSH 호스트 키, 앱 번들 해시를 결속한다. 맥의 시험용 고정 진입점에서 양쪽 앱을 DNS 이름과 CA까지 검증한다. 양쪽 PostgreSQL 시스템 ID·버전·TLS를 독립 조회한다.
3. 쓰기 요청을 멈추고 기존 쓰기 권한과 세션을 닫는다. 기존 어댑터로 주문·작업·멱등성 테이블과 시퀀스를 복사한다. 각 효과는 새 어댑터 인스턴스를 통해 되읽는다.
4. 데이터와 시퀀스 대조, 원본 쓰기 거부, 목적지 단일 쓰기, 진입점 응답을 확인한다. 목적지 신규 주문의 ID를 실제 시퀀스 다음 값과 대조한다.
5. 목적지의 신규 주문까지 복사해 복귀한다. 두 DB를 다시 대조하고 출발지 단일 쓰기와 고정 진입점에서의 주문 조회를 확인한다. 실패한 HTTP 업무 요청을 SQL 쓰기로 대체하면 직접 이전 결과를 통과로 기록할 수 없다.
6. 각 방향의 HTTP 결과·효과 측정값·쓰기 정지 관측 구간을 저장한다. 실패 시에도 생성 범위를 정리하고 각 클라우드 API에서 남은 시험 자원을 재조회한다.

## 3. 운영 프로필에 필요한 추가 검증

- **관리형 PostgreSQL** — RDS와 Cloud SQL에서 접속·복제 권한, TLS, 슬롯과 WAL 상한, 스키마·시퀀스 보정, 쓰기 중 최종 변경 추적과 역동기화를 두 방향으로 검증한다. 이 리포지토리의 관리형 DB 어댑터 통합 시험은 별도 진입점이다. [RDS 논리 복제](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.FeatureSupport.LogicalReplication.html) · [Cloud SQL 논리 복제](https://docs.cloud.google.com/sql/docs/postgres/replication/configure-logical-replication) · [PostgreSQL 17 복제 제약](https://www.postgresql.org/docs/17/logical-replication-restrictions.html)
- **진입점과 전송망** — AWS↔GCP 전용 사설 경로, 고정 공개 주소, TLS 종료, 세션 재접속을 실제로 검증한다. 출발지 장애를 견디는 프로필에는 진입점과 실행 제어의 독립성 시험도 포함한다. [AWS와 Google Cloud HA VPN](https://docs.cloud.google.com/network-connectivity/docs/vpn/how-to/connect-ha-vpn-aws-peer-gateway)
- **보호와 종속성** — IAM 권한 대조, 저장소의 객체 해시·권한, KMS·Secret 대체, 감사 로그, 작업자 중복 방지와 백업 복원을 각 환경에서 독립 측정한다.
- **가용성과 비용** — 대표 부하에서 실패·유실·중복·쓰기 정지·복귀 시간을 관측하고 승인된 목표와 비교한다. 전송·이중 운영 비용과 정리 결과도 기록한다.

## 4. 구현과 검증 기록

- 개발 기준은 GCE→RKE2 작업의 `4812424`다.
- AWS↔GCP의 실행 원문에는 실제 자원 식별 정보가 들어가므로 증거 디렉터리를 Git 밖에 둔다. 문서에는 비식별 검증 요약만 남긴다.

## 5. 재현 명령

저장소 루트에서 `src`, `tests`, `infra/personal-journey`를 Python 검색 경로에 두고 실행한다. 로컬 시험에는 Docker에 캐시된 PostgreSQL 17 이미지가 필요하다. 각 방향에서 새 DB 두 개와 HTTPS 앱 두 개를 띄운 뒤 종료 및 삭제를 확인한다.

```bash
PYTHONPATH=src:tests:infra/personal-journey \
  python tests/qualification_direct_cloud_local.py /private/tmp/sova-direct-local-new
```

실환경에는 이전 개인 GCP 프로젝트의 Compute·IAP가 이미 활성화돼 있어야 한다. AWS는 STS로 지정된 개인 계정과 일치해야 한다. 기존 EC2 Instance Connect 서비스 연결 역할이 있으면 재사용한다. 역할이 없는 개인 계정은 `--allow-temporary-eice-role`을 명시해 AWS 표준 서비스 역할을 생성할 수 있다. 실행 ID 설명과 역할 ID로 소유권을 확인하고, 시험 엔드포인트를 정리한 뒤 IAM 삭제 작업 및 역할 부재를 검증한다. 다른 작업이 만든 역할은 삭제하지 않는다. VM에는 단기 종료 설정을 두고, 시험 종료 시 네트워크·디스크·접속 엔드포인트까지 API로 별도 확인한다. [AWS 서비스 연결 역할](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/eice-slr.html)

승인된 GCP 프로젝트를 `SOVA_GCP_TRIAL_PROJECT`에 설정한다. 먼저 각 방향별 새 폴더로 `--preflight-only`를 실행한다. 양쪽 신원·이미지 조건을 확인한 뒤 `preflight_passed`와 `provisioning_ready`가 모두 참이면 다른 새 폴더에서 `--preflight-only`를 뺀 명령을 실행할 수 있다. 역할이 없고 임시 역할 사용을 명시하지 않은 읽기 전용 실행은 `aws_access_mode: eice-role-absent`와 `provisioning_ready: false`를 기록한다. 개인 AWS·GCP에서 이 조건으로 두 공급자 사전 조회를 확인했다. 리소스 생성은 시작되지 않았다.

```bash
PYTHONPATH=src:tests:infra/personal-journey \
  python infra/personal-journey/qualify_aws_gcp.py \
  --aws-profile default --direction aws-to-gcp \
  --artifacts /private/tmp/sova-aws-to-gcp-preflight-new --preflight-only
```

반대 방향은 `--direction gcp-to-aws`와 새 출력 폴더를 사용한다. 성공과 실패 모두 `result.json`을 기록한다. `passed`는 업무 검증이며 `cleanup_verified`는 양쪽 클라우드 인벤토리의 정리 결과다. 후속 정리는 해당 방향의 동일한 실행 폴더와 `--cleanup-only`로 실행한다. 쓰기 정지 관측값에는 쓰기 중지 효과 시작부터 경로 검증 완료까지의 시간이 포함된다. 대표 부하의 사용자 요청 지연이나 실패율은 별도로 측정한다.

## 6. 검증 결과 · 2026-12-04

| 검증 | 효과 되읽기 | 실제 업무 HTTPS | 전환 / 복귀 쓰기 정지 관측 구간 |
| --- | ---: | ---: | --- |
| AWS→GCP 방향 하네스의 로컬 실행 | 15/15 | 5/5 | 2.584초 / 2.252초 |
| GCP→AWS 방향 하네스의 로컬 실행 | 15/15 | 5/5 | 2.525초 / 2.423초 |

각 방향에서 독립 PostgreSQL 17 두 대를 실행했고, TLS 검증, 데이터·시퀀스 대조, 단일 쓰기, 목적지 신규 주문의 출발지 재조회가 모두 통과했다. 첫 실행은 Docker 자동 삭제 응답보다 빠르게 조회해서 정리 단계가 실패했다. 삭제 상태 재조회를 반영해 두 방향을 새로 실행했고, 마지막 Docker 인벤토리에서 이번 시험 컨테이너 0개를 확인했다.

GCP 개인 프로젝트 활성 상태, Compute·IAP 활성화, 고정 Debian 이미지 READY와 x86_64는 실제 API에서 확인했다. 로컬 검증 시점에는 AWS 신원 조회가 승인 검토에서 보류됐다. 이 단계에서 과금 리소스 생성은 없었다. 이후 개인 클라우드 시험 결과는 7절에 기록했다.

## 7. 개인 클라우드에서의 직접 시험 · 2026-12-04 KST

당사자 요청에 따라 이전 팀 작업의 AWS 프로필 대신 개인 프로필을 사용했다. STS 계정과 등록된 개인 GCP 프로젝트를 대조했다. AWS 서울과 GCP 서울에 실행 전용 Debian x86_64 VM을 두고 PostgreSQL 17 및 동일 주문 앱 번들의 HTTPS 응답을 검증했다. 앱과 PostgreSQL은 각 VM의 루프백에 바인딩했다. Mac의 고정 시험 주소가 AWS와 GCP의 인증된 터널을 사용해 요청을 전달했다.

먼저 AWS에서 주문을 생성하고 GCP 전환 뒤 새 주문을 생성했다. AWS로 복귀한 뒤 그 주문을 같은 진입점에서 조회했다. 모든 효과의 독립 되읽기, 업무 요청, 양쪽 데이터·시퀀스 일치와 단일 쓰기를 확인했다.

첫 실행의 AWS 정리 확인 중 IAM API가 `NoSuchEntity`를 반환했다. 별도 조회에서 IAM 역할과 AWS 시험 VPC·디스크의 부재를 확인했고, 같은 실행 ID로 재조정해 AWS·GCP 정리 완료를 기록했다. 새 구현은 삭제 작업 조회가 일시적으로 실패하면 실제 역할 부재를 확인하고, 역할이 남아 있으면 정해진 시간 동안 다시 조회한다.

| 독립 실행 | 효과 되읽기 | 실제 업무 HTTPS | 전환 / 복귀 쓰기 정지 관측 구간 |
| --- | ---: | ---: | --- |
| AWS→GCP→AWS | 15/15 | 5/5 | 9.220초 / 13.576초 |
| GCP→AWS→GCP | 15/15 | 5/5 | 13.322초 / 10.018초 |

두 실행은 각각 새 시험 VM과 별도 PostgreSQL 17.12 데이터베이스를 사용했다. 양쪽에서 목적지에 쓴 주문의 복귀 후 보존을 확인했다. 측정 시간에는 쓰기 중지 효과 시작부터 경로 되읽기까지가 포함된다. 공개 진입점, 지속 쓰기 부하, 관리형 DB 및 무중단 운영 자격은 별도 검증 범위다.

09:01:50 KST 별도 인벤토리 재조회에서 두 실행 ID 모두 AWS 인스턴스·EBS·접속 엔드포인트·게이트웨이·서브넷·보안 그룹·VPC 0개, GCP VM·디스크·방화벽·서브넷·네트워크 0개를 확인했다. 임시 AWS IAM 서비스 역할도 남아 있지 않았다.
