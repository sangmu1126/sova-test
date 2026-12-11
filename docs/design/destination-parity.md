# 이전 대상에서의 기능과 보호 재현

출발지와 목적지의 업무 동작과 보호 목적을 같은 시험으로 확인한다. 관측 화면과 운용 전환 승인에는 각각 요구되는 증거가 있다.

목적지는 기존 Kubernetes 또는 독립 Linux VM으로 등록할 수 있다. 프로필과 검증 증거는 런타임별로 관리한다. [온프레미스 실행 환경과 인수 기준](onprem-runtime-adapters.md)

## 공통 판정 모델

각 요구는 `requirement_id / source evidence / target implementation / scope / revision / validation / expiry / exception`에 연결한다. 상태는 충족·위반·미확인·승인된 예외다. 기능의 provider 제공 여부, Sova 어댑터 구현 여부, 해당 환경 검증 여부를 분리한다. 미확인된 필수 보호는 실행을 차단한다.

| 요구 | 클라우드 경로 | 온프레미스의 구현·시험 |
| --- | --- | --- |
| 신원·권한 | IAM·workload role·단기 자격 | 조직 OIDC·앱별 서비스 신원·RBAC·짧은 인증서, 실제 교차 앱 거부 |
| 비밀 | Secrets Manager·KMS | 고객 비밀 저장소·키 접근 분리·회전·복구, 앱에 필요한 참조만 전달 |
| 네트워크 | SG·사설 경로·경계 제어 | 검증된 CNI NetworkPolicy·방화벽·egress, metadata·관리망·공유 서비스 예외 확인 |
| 암호화 | TLS·저장 암호화·관리 키 | 신뢰 체인·hostname·키 보관·권한·회전·폐기·backup 복원 확인 |
| 감사 | 서비스별 감사 이벤트 | 신원·행위·대상·결과·정책 revision의 중앙 수집, 변경 방지 저장·보존·검증 |
| 가용성 | 다중 장애 영역·관리형 복구 | 노드·전원·스토리지 실패 영역과 복제·복구 실측 |
| 관측 | 서비스별 지표·로그 | OTel 수집·누락/만료·알림·제어면 단절 시 보존 |

Kubernetes namespace만으로 적대적 테넌트의 충분한 격리를 선언하지 않는다. 민감도에 따라 전용 노드·클러스터·프로세스·DB·키·수집 경계를 고른다. k3s 단일 노드를 Multi-AZ와 동등하게 표시하지 않는다.

## 대상의 장점 활용

동일 기능 최소 재현과 대상 최적화를 분리한다. 이전 후 관리형 DB·객체 저장소·로컬 AI 같은 이점은 비용·락인·보호 변화와 함께 별도 후보로 제안한다. 데이터 위치·라이선스·지연·복구 요구를 통과한 후보만 비교한다. 검증하지 않은 관리형 기능을 자동 치환하지 않는다.

## 게이트와 증거

배포 전 정책 검사 → 실제 자원 readback → 정상 동작·권한 거부 시험 → 장애·회전·복원 시험을 연결한다. 하나의 시험이 모든 통제를 증명하지 않는다. 화면은 양쪽 요구·구현·근거·차이·예외 만료를 보여준다. IAM→RBAC 변환은 권한 의미·상속·관리 권한 차이를 검토한 결과여야 한다.

## 2026-11-02 구현 경계

상담 reference workload의 실제 컨테이너에서 인증서/hostname 검증 PG 연결, 잘못된 CA·비밀번호의 거부와 복원, 비루트·읽기 전용 실행, 재시작 후 DB·파일 보존을 확인한다. 운영자 schema/초대 관리 도구를 서비스 이미지에 넣지 않는다.

S3 선택은 명시적 환경 설정이며 bucket owner·동일 계정/리전의 정확한 KMS key ARN·고정 prefix·조건부 PUT·checksum·크기·전송 한도를 요구한다. 임의 AWS endpoint와 cloud 실패 후 local fallback은 허용하지 않는다. 이 경로의 현재 검증은 SDK 응답 대체물이며 실제 S3/KMS 자격이 아니다. Local volume의 암호화·HA나 Secrets Manager→온프렘 비밀 저장소의 운영 동등성은 별도 시험이다.


## 콘솔의 목적지 비교 계약

운영 서버에 `SOVA_OPERATIONAL_READ_MODELS_FILE`을 설정한다. 기존 버전 1 등록 파일의 `applications[].destination_capabilities`에 시험 결과의 절대경로인 `file`, `run_id`, `assessment_scope`와 `direction`을 지정한다. `direction.source`와 `direction.target`은 각각 `environment_id`, `provider`, `backend`, `profile_sha256`을 가진다. 한 앱의 출발지와 목적지는 환경 ID와 프로필 해시가 서로 달라야 한다. 같은 앱에 기존 AWS·GCP 시크릿 시험을 연결하는 등록 형식도 지원한다.

| 콘솔의 비교 결과 | 필요한 관측 |
| --- | --- |
| 유지 확인 | 양쪽의 같은 통제를 최근에 확인했고 양쪽 모두 기준을 충족한다. |
| 개선 확인 | 최근 출발지 시험에서 기준 미충족을 확인했으며 목적지는 충족한다. |
| 기준 미충족 | 최근 목적지 시험에서 기준 미충족을 확인했다. |
| 추가 근거 필요 | 한쪽 이상이 미검증·일부 확인이거나 관측 후 1시간이 지났다. |

비교 문서 버전 2는 제어면의 공통 보호 프로필 7개, 관측 전달, 장애 복구의 양쪽 결과를 모두 받는다. 결과마다 시각과 증거 SHA-256을 함께 기록하며 미검증인 경우 두 값은 비워 둔다. 집계 문서와 등록 파일의 앱·실행·양쪽 프로필·인수 범위가 일치해야 한다. 격리 시험(`fixture_runtime`)과 등록된 운영 환경(`registered_runtime`)은 등록할 때 지정한다. 다른 앱의 요청에는 해당 파일의 결과를 노출하지 않는다.

관리형 DB, 관리형 객체 저장소, 목적지 내부 AI 추론은 후보 환경의 프로필과 업무 기능, 데이터 위치, 보호, 복구, 비용을 각각 확인한다. 하나라도 현재 기준을 충족하지 못하면 차단하고, 확인이 빠지면 보류한다. 모두 충족하면 운영자가 채택 여부를 검토할 수 있다. 조회 API는 비교표와 증거 해시를 제공한다. 실행 권한에는 별도 서명된 보호 증명과 기존 게이트가 필요하다.

## 실환경 인수 방법

| 검사 | 실제 목적지에서 확인할 내용 |
| --- | --- |
| 앱 간 접근 거부 | 자기 앱의 정상 접근과 다른 앱 신원의 거부를 같은 대상에서 확인한다. |
| 시크릿 회전·폐기 | 읽을 수 있는 현재 버전을 대조한 뒤 구버전과 회수 토큰이 실제로 거부되는지 확인한다. |
| 송신·관리망 격리 | 허용한 업무 요청은 유지되고 다른 앱·관리망·미승인 외부 경로는 거부되는지 각각 확인한다. |
| TLS 상대 검증 | 정상 CA·서버 이름·클라이언트 신원으로 연결하고 호스트명·CA·클라이언트 실패를 구분한다. |
| 저장 암호화 키 접근 | 저장된 암호문과 정상 복호화, 다른 키나 신원으로 복호화할 때의 거부를 확인한다. |
| 감사 로그 수집·무결성 | 정상·거부 이벤트가 감사 저장소까지 도착하는지 추적하고 보존 정책, 변조 검출, 조회 제한을 확인한다. |
| 백업 복원·무결성 | 운영 접속 경로와 분리한 목적지에 실제 복원하고 업무 데이터·시퀀스·권한 상태를 대조한다. |
| 관측 데이터 전달 | 두 환경에서 같은 업무 요청의 지표·로그가 인증된 경로로 수집되며 잘못된 생산자를 거부하는지 확인한다. |
| 장애 복구·가용성 | 장애 단위와 복구 목표를 먼저 정하고 앱·데이터 복구와 중복 writer 방지를 실제 요청으로 확인한다. |

[독립 Linux VM 인수 시험](../../tests/integration/test_linux_vm_runtime_live.py)에 `SOVA_TEST_DESTINATION_COMPARISON_DIR`을 설정하면 이미 존재하지 않는 전용 디렉터리에 `comparison.json`, `read-model.json`과 해당 실행에서 확인한 결과를 기록한다. 클라이언트 인증서, 시험 자격, 데이터 값은 보고서에 넣지 않는다. 개별 시험에서 확보한 운영 환경과 무관한 결과는 기존 통합 증거로 따로 보존한다.

[OpenBao KV v2](https://openbao.org/docs/secrets/kv/kv-v2/)의 시크릿 버전·폐기와 [로컬 OpenBao 시험](../../tests/integration/test_onprem_object_encryption.py), [OTel Collector 송신 시험](../../tests/integration/test_otel_collector_runtime.py), [PostgreSQL 보호 증명 시험](../../tests/security/integration/test_postgres_protection_parity.py)에서 각 통제의 실측 절차를 확인할 수 있다.
## Azure 설정의 읽기 전용 조사

`sova discover-azure-arm`은 고정된 등록 파일과 그 정규 JSON의 SHA-256을 받는다. 등록에는 `version: 1`, 앱·테넌트·환경·자원 범위(`scope`), Azure 구독·리소스 그룹·종류·이름·리전·유효기간을 지정한다. 인증 토큰은 `scope`, `token`, `expires_on`을 가진 별도 소유자 전용 파일에서 읽고, `https://management.azure.com/.default`에 결속한다. 고정 ARM 주소의 GET만 호출하며 요청 전후로 등록을 다시 확인한다. `--help`에서 입력 이름을 확인할 수 있다.

| 등록 자원 | 반환하는 설정 |
| --- | --- |
| Container Apps | 준비됐다고 보고된 배포 revision의 일치, revision 방식, 외부·평문 인입 허용, 이미지 digest 고정 여부 |
| PostgreSQL Flexible Server | 공개 네트워크, Microsoft Entra·비밀번호 인증, 백업 보관·지역 이중화, HA 방식·대기 서버 상태, 기본·지역 백업의 고객 관리 키 상태 |
| Storage Account | 공개 네트워크·Blob·공유 키 허용, HTTPS 강제, 최소 TLS, 네트워크 기본 동작 |
| Azure Kubernetes Service | 사설 API 설정·공개 접근·로컬 계정·Run Command 제한, Kubernetes 및 Azure RBAC, OIDC·워크로드 신원, 네트워크 정책·Key Vault 키 설정 |

누락된 설정은 미확인으로 남긴다. 응답에서 시크릿·태그·실제 인증값·서비스 URL을 반환하지 않는다. 합성 응답으로 다른 경로·범위, 리디렉션, 초과 크기, 권한 회수를 거부하고 비밀 값이 결과에 포함되지 않는 것을 시험했다. Azure 리소스에 실제로 접속한 검증은 별도다. 운영 자격에는 테넌트 전용 읽기 역할, 실제 정상·거부 요청, 앱의 기능·데이터·복구 검증이 필요하다. 이 출력은 설정 관측이며 이전 실행 권한을 만들지 않는다. [Container Apps API](https://learn.microsoft.com/en-us/rest/api/resource-manager/containerapps/container-apps/get?view=rest-resource-manager-containerapps-2025-07-01) · [PostgreSQL API](https://learn.microsoft.com/en-us/rest/api/postgresql/servers?view=rest-postgresql-2024-08-01) · [Storage API](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/get-properties?view=rest-storagerp-2025-08-01)

### Azure PostgreSQL의 키와 대기 서버 상태

ARM 응답의 키 방식이 `AzureKeyVault`일 때 주 저장소 키의 유효 상태를 표시한다. 지역 이중화 백업이 활성화된 경우에만 그 백업 키의 유효 상태를 별도로 표시한다. 대기 서버의 관측 상태와 설정된 HA 방식을 함께 표시하며, 둘의 조합이 상충하면 상태는 미확인으로 남긴다. 키 주소·신원 ID·영역 이름을 내보내지 않는다. 응답의 키 상태와 HA 상태를 실제 복호화·복원·장애 복구 증거로 사용하지 않는다. 합성 ARM·공개 단가·FOCUS 입력 단위 시험 63개가 통과했다. [Azure PostgreSQL Flexible Servers Get](https://learn.microsoft.com/en-us/rest/api/postgresql/servers/get?view=rest-postgresql-2024-08-01)

### Key Vault의 시크릿·감사 기능 조사

`discover-azure-arm`에 `Microsoft.KeyVault/vaults`를 등록하면 Azure의 조회 API에서 데이터 접근 RBAC, 공개 네트워크, 방화벽 기본 동작, 신뢰 서비스 예외, 삭제 보존·완전 삭제 보호 설정을 읽는다. 필드가 없거나 알 수 없는 값이면 미확인으로 남긴다. 데이터 API를 호출하거나 시크릿·키·접근 정책 본문을 반환하지 않는다. [Vaults Get](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/get?view=rest-keyvault-keyvault-2024-11-01)

감사 설정도 조사하려면 같은 등록에 `diagnostics.name`과 같은 구독의 `diagnostics.workspace_resource_id`를 넣는다. 등록된 Key Vault의 정확한 하위 설정을 GET으로 확인한다. `AuditEvent`나 해당 카테고리 그룹의 활성 여부, 지정한 Log Analytics 워크스페이스와의 일치 여부, 추가 전송 대상 존재 여부만 기록한다. 다른 테넌트에서 온 값이나 설정 조회만으로 감사 배달을 통과시키지 않는다. [Diagnostic Settings Get](https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings/get?view=rest-monitor-2021-05-01-preview) · [Key Vault 로그 카테고리](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-keyvault-vaults-logs)

합성 ARM 응답을 사용한 23개 시험에서 등록 파일 지문, 주소 바꿔치기 거부, 중간 권한 회수, 다른 워크스페이스 표시, 규칙·식별자 비노출을 확인했다. 운영 자격에는 실제 앱 권한의 허용·다른 앱 권한의 거부, 키 회전·복원, 실제 감사 이벤트가 지정 저장소에서 조회되는지 시험해야 한다.

### AKS의 제어면·감사 설정 조사

`Microsoft.ContainerService/managedClusters`를 등록하면 ARM에서 보고한 현재 Kubernetes 버전과 제어면의 보호 설정을 읽는다. OIDC 발급기와 워크로드 신원 활성 여부를 각각 기록한다. 관리 그룹의 식별자, 발급기 주소·서브넷·키 위치는 응답에서 제외한다. 클러스터 자격 파일이나 운영 명령은 요청하지 않는다. [AKS Managed Clusters Get](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/get?view=rest-aks-2026-02-01)

지정한 진단 설정의 `kube-audit`와 `kube-audit-admin`을 구분한다. 변경 작업 로그만 켜져 있으면 조회를 포함하는 전체 로그는 확인되지 않은 상태로 둔다. 카테고리 그룹만 지정한 경우도 개별 로그 설정을 확정하지 않는다. 실제 배달 여부는 해당 워크스페이스에서 시험 이벤트를 조회해 확인한다. [AKS 감사 로그 범위](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoft-containerservice-managedclusters)

합성 ARM 응답을 사용해 AKS·Key Vault의 등록 범위, 진단 전 권한 회수, 다른 리소스 응답 거부, 워크스페이스 일치, 비공개 속성 제거와 CLI 등록 해시를 확인했다. Azure와 AI 정책 단위 시험 49개가 통과했다. Azure 자원 생성이나 실제 AKS 호출은 없었다.

### Azure Blob의 버전 보존과 복원 설정 조사

Storage Account 등록에 `"inspect_blob_service": true`를 지정하면 계정·리전을 확인한 뒤 같은 계정의 `blobServices/default`를 읽는다. 읽기 역할의 범위는 등록 계정과 이 하위 리소스로 제한한다. 하위 조회 직전과 결과를 반환하기 전에 등록 지문과 토큰 유효기간을 다시 확인한다. [Blob Services 조회 API](https://learn.microsoft.com/en-us/rest/api/storagerp/blob-services/get-service-properties?view=rest-storagerp-2025-08-01)

결과는 Blob 버전 보존, Blob·컨테이너 소프트 삭제, 변경 피드, 시점 복원 설정을 담는다. 설정이 빠졌거나 값이 올바르지 않으면 미확인으로 남긴다. 변경 피드의 무기한 보존은 응답에 명시된 경우만 표시한다. 시점 복원 일수는 그 값이 Blob 소프트 삭제 보존일보다 짧을 때 표시한다. 실제 복원 여부는 별도 운영 시험으로 확인한다.

합성 ARM 응답에서 다른 계정의 하위 리소스, 부모 리전 불일치와 하위 조회 전 권한 회수를 거부했다. CORS 원문과 자격증명이 결과에 포함되지 않음을 확인했다. Azure 실계정에서 Blob 생성·복원·권한 거부는 검증 범위에 남아 있다.

### Azure VM의 게스트 보안 설정 조사

`discover-azure-arm`에서 `Microsoft.Compute/virtualMachines`로 등록한 VM 한 대의 선언을 읽는다. 같은 구독·리소스 그룹·VM·리전을 확인하며 구독 전체를 탐색하거나 게스트에 접속하지 않는다. 요청은 등록된 VM의 ARM GET 한 건이다. [Azure Virtual Machines Get](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/get?view=rest-compute-2025-04-01)

결과에는 OS 유형, Trusted Launch 또는 Confidential VM 구성, Secure Boot·vTPM·호스트 암호화, 관리 신원 유형, Linux 비밀번호 인증 비활성화 및 VM Agent 요청 여부를 담는다. 신원 ID·관리자 정보·공개키·디스크 경로는 응답에서 제외한다. 누락된 선언이나 지원 범위 밖 조합은 미확인으로 기록한다. 게스트에서의 실제 접속 거부와 키 검증, 네트워크 분리, 복구는 운영 인수에서 시험한다.

Azure ARM의 합성 응답으로 이 동작을 확인했다. Azure 인벤토리·공개 단가 단위 시험 57개가 통과했다. 이번 시험에서는 Azure에 자원을 생성하거나 실제 VM을 조회하지 않았다.
