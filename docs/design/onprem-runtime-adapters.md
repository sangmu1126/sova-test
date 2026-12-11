# 온프레미스 실행 환경과 인수 기준

온프레미스 고객은 기존 Kubernetes 또는 독립 Linux VM을 등록한다. RKE2는 Kubernetes 경로의 실측 기준 환경이다. 제어면은 런타임 종류와 관계없이 테넌트·앱·출발지·목적지·등록 revision에 결속된 서비스 계약과 이전 정책을 평가한다.

| 환경 | 앱 실행 | 보호와 인수 |
| --- | --- | --- |
| 고객 Kubernetes | 고객이 등록한 클러스터의 namespace에서 OCI 워크로드를 실행한다. | 클러스터 신원, 전용 서비스 계정, 네트워크 정책의 실제 거부, 이미지·서비스 검증, 기존 감사 경로를 확인한다. 배포판과 CNI별 증거를 기록한다. |
| 독립 Linux VM | `linux-vm-oci` 프로필에서 VM-local Docker Engine에 사전 검증한 네이티브 OCI 이미지를 배치한다. | VM·앱 범위를 확인하고 앱 전용 브리지, 실행 UID, 읽기 전용 파일시스템, 제한된 루프백 포트와 실제 HTTP 응답을 확인한다. 고객 운영 경로에서 호스트 방화벽, 서비스 신원, TLS, 비밀 회전과 감사 수집을 별도로 시험한다. |

PostgreSQL, 객체 저장소, OpenBao 등은 앱과 독립된 자원이다. 제품 계약은 실제 사용하는 기능, 권한, 암호화·복구 요구를 각각 평가한다. Kubernetes 중심 워크로드의 PVC·세션·네트워크 정책은 VM용 구현과 시험이 필요하다. 이전 적격성은 실행 종류, 아키텍처, 구성 버전과 등록 revision을 포함하는 프로필 지문에 결속된다. 프로필이나 방향이 바뀌면 해당 경로의 증거를 다시 제출한다.

## 독립 Linux VM 운영자 경로

1. Docker Engine 28 이상이 있는 고객 VM에서 실행 주체와 Unix 소켓 소유권을 확인한다. Docker 소켓은 VM 관리자 권한에 해당하므로 앱, 샌드박스 및 중앙 콘솔에 노출하지 않는다. VM의 직접 라우팅, 경계 방화벽과 송신 차단은 고객 인수 항목으로 측정한다. IP masquerade 설정은 방화벽 정책을 대체할 수 없다.
2. 아웃바운드 IP masquerade를 끈 앱 전용 IPv4 브리지(`com.docker.network.bridge.enable_ip_masquerade=false`)와 필요한 경우 앱 전용 로컬 설정 볼륨을 준비한다. 두 자원에 `io.sova.tenant_id`, `io.sova.application_id`, `io.sova.environment_id` 라벨을 붙인다. 다른 VM의 의존 서비스가 필요하면 허용한 사설 경로를 제공하고 실제 연결·거부를 검증한다. 볼륨은 실행 UID 10001이 읽을 수 있도록 신뢰된 운영 경로에서 작성한다. 자격은 파일로 제공하며 런타임이 `/run/sova`에 읽기 전용으로 마운트한다.
3. 서명과 전달 출처를 검증한 네이티브 이미지를 미리 반입한다. 로컬 Docker 이미지 ID를 등록한다. OCI 레지스트리 manifest digest와 Docker 로컬 이미지 ID는 엔진이 보고한 값에 따라 별도로 기록한다.
4. 환경 프로필에 `provider: on_prem`, `compute_backend: linux-vm-oci`를 기록한다. 프로필의 `versions.docker`에는 대상 엔진의 실제 버전을 사용한다. 기존 Registry의 환경 프로필 JSON과 운영자 전용 VM 등록 파일을 아래 명령에 사용한다. 공개 API로 설치를 요청할 수 있는 경로는 별도 제품 작업이다.

```sh
sova onprem-vm-inspect --profile environment-profile.json --registration runtime.json
sova onprem-vm-prepare --profile environment-profile.json --registration runtime.json
```

`runtime.json`은 실행 사용자가 소유한 권한 `0600` 파일이다. 정확한 입력은 `version`(1), `tenant_id`, `application_id`, `environment_id`, `profile_digest`, `daemon_id`, `socket`, `image_id`, `network_id`, `config_volume`(사용하지 않으면 null), `host_port`, `container_port`, `health_path`, `expires_at`이다. 포트는 1024 이상이며 호스트 포트는 IPv4 루프백에 바인딩한다. 자원 변경 권한과 등록 입력의 승인은 로컬 운영자에게 있다. 파일에 키·토큰 값은 넣지 않는다.

`inspect`는 현재 자원과 라이브 응답을 조회한다. `prepare`는 일치하는 앱만 준비하며, 반복 호출에서 정상 실행 중인 앱을 재생성하지 않는다. 기존 자원이 다르거나 종료됐으면 조사 대상으로 둔다. 명령 종료 코드 0은 실제 루프백 HTTP 성공, 1은 유효한 등록이지만 응답 확인 전, 2는 등록·실행 환경·조회 오류다. 런타임 결과의 `authorizes_execution`은 항상 false다.

## 진입점과 전환

VM의 루프백 HTTP 포트는 같은 VM의 신뢰된 프록시가 받아 사설 TLS로 노출한다. 중앙 진입점은 고객이 검증한 엔드포인트를 사용한다. Kubernetes 기반 진입점을 이미 운영한다면, 고객 VM의 사설 TLS 엔드포인트를 선택자 없는 Service와 관리되는 EndpointSlice로 연결할 수 있다. 이 모델에서 Kubernetes는 진입점 쪽의 운영 선택이다. 관리망·고정 엔드포인트·백엔드 TLS·헬스 체크·직접 접근 차단 시험을 해당 배치에서 확인해야 한다. [Kubernetes Service 문서](https://kubernetes.io/docs/concepts/services-networking/service/#services-without-selectors)

쓰기 권한 변경과 트래픽 전환은 기존 Sova 승인·실행 원장 및 독립 판정 경로를 사용한다. 원본 쓰기 차단, 최종 데이터 대조, 목적지 쓰기 검증, 사용자 경로 재조회, 신규 쓰기 보존을 포함한 복귀가 통과한 방향만 전체 이전으로 기록한다. VM 기동·헬스 확인의 증거 유형은 실행 환경 관측이다.

## 2026-12-05 검증 기록

- 기준 소스 `cd616b02c1ce848a163219a4d2446d5de4c80b9b`에서 독립 작업 브랜치를 만들었다. 런타임 어댑터, 운영자 CLI, 프로필 경계 시험을 추가했다.
- Docker Desktop의 Linux arm64 엔진 29.9.2에서 사전 반입한 주문 앱 이미지 `sha256:f80bc08328b0f962151b949706589bd5db3a12803dfa3096fb700bd3fad5e208`를 Kubernetes 없이 실행했다. 별도 PostgreSQL 컨테이너에 CA·호스트명을 검증하는 TLS와 애플리케이션 전용 DB 역할을 사용했다.
- CLI에서 앱 부재, 준비, 실행 이미지·HTTP 읽기, 반복 준비, 종료 관측을 확인했다. 주문 API에서 인증 없는 요청 401, 인증한 요청 성공, 같은 요청 재전송 후 같은 영수증, 조회 성공, DB 주문 1행을 확인했다. 시험용 컨테이너·볼륨·브리지가 제거됐음을 확인했다. [Linux 런타임 인수 시험](../../tests/integration/test_linux_vm_runtime_live.py)
- 단위 시험 1,565개가 통과했다. RKE2 프로필에 발급한 검증 기록을 같은 앱의 VM 프로필에 적용하면 `QUALIFICATION_BINDING_MISMATCH`로 차단되고, VM 자체 기록을 제출한 경우에만 별도로 평가한다. [프로필 결속 회귀 시험](../../tests/unit/test_capability_catalog.py)
- 이 시험의 검증 범위는 실행 환경, 루프백 HTTP, 전용 PostgreSQL 연결과 업무 응답이다. 고객 VM의 프라이빗 Edge, 호스트 방화벽, 운영 관측·비밀 회전 및 AWS에서 독립 VM으로 트래픽과 DB를 옮기는 전체 검증은 별도 기록이 필요하다.

## 사설 Edge와 이전 계획 연결

독립 Linux VM용 HAProxy 설정은 [infra/linux-vm/haproxy.cfg](../../infra/linux-vm/haproxy.cfg)에 있다. 샘플은 루프백의 8443 포트에서 작업자 클라이언트 인증서를 요구하며, VM 앱의 루프백 8080 포트로만 요청을 보낸다. 운영 설치는 관리망에 도달할 수 있는 승인된 주소로 한정하고, 대상 APP의 루프백 포트와 TLS 인증서를 등록 값에 맞춘다. 관리용 건강 검사 주소는 기존 사용자의 컷오버 주소와 독립적으로 운영한다.

- VM 프로필의 `versions.oci-image`에는 등록 및 검증한 로컬 OCI 이미지 ID를 기록한다. 새 이미지를 적용하면 프로필과 해당 방향의 증거를 다시 만든다.
- 실행 파일 버전 2의 해당 방향에만 `target_runtime`을 지정한다. 필드는 `observation_file`, `url`, `ca_file`, `client_cert_file`, `client_key_file`이다. `url`은 등록된 사설 HTTPS 헬스 엔드포인트이고 나머지는 작업자 호스트 절대경로다. 개인 키와 관측 파일은 작업자 소유의 권한 `0600` 파일을 사용한다.
- VM의 신뢰된 운영 프로세스가 `sova onprem-vm-inspect`의 JSON을 짧은 주기로 전달한다. 작업자는 60초 이내 관측, 앱·환경·프로필·이미지 일치, 실제 mTLS 응답에 나타난 앱 ID·이미지·출발지 또는 목적지 표지를 확인한다. 관측이 기한을 넘기거나 TLS 연결·응답이 맞지 않으면 판정이 실패한다. 파일은 검증된 운영 경로에서만 원자적으로 교체하며, 로컬 파일의 신뢰는 OS 권한과 전달 경로에 의존한다.
- 계획은 대상 준비 단계와 쓰기 활성화 의도를 기록하는 플랫폼 단계에 각각 새 측정을 요구한다. 기존 판정·승인·효과 원장이 이 결과를 소비한다. VM 등록이 없는 방향에 VM 계획을 배정하거나, VM 검사 요구가 빠진 계획을 VM 실행 설정으로 실행하면 작업자가 거부한다.

로컬 인수는 실제 HAProxy, Linux OCI 주문 앱과 PostgreSQL을 임시 브리지에서 사용한다. 작업자 인증서가 있는 HTTPS 요청으로 실제 앱 표지를 읽고, 클라이언트 인증서 없는 접속은 거부되는지 확인한다. 같은 계획에서 두 관측 지점이 동작하는지 검증하고, 프로필이 다른 관측이나 닫힌 Edge는 실패하는지 확인한다. 이 계획의 등록 서명과 승인 경계는 시험용이며 실제 AWS 등록·트래픽·DB 쓰기 권한은 이 시험에서 사용하지 않는다. 실행 후 앱·DB·Edge 컨테이너, 설정 볼륨과 전용 브리지를 정리한다.

재현에는 사전 반입한 앱·HAProxy 이미지와 전용 Docker 엔진을 사용한다. `SOVA_TEST_LINUX_OCI_SOCKET`, `SOVA_TEST_LINUX_OCI_IMAGE`, `SOVA_TEST_LINUX_EDGE_IMAGE`를 지정하고 `pytest tests/integration/test_linux_vm_runtime_live.py`를 실행한다. 시험에서 사용하는 PostgreSQL 이미지 `postgres:17`도 미리 적재한다.

2026-12-05 후속 검증에서 전체 단위 시험 1,578개와 최종 mTLS 통합을 포함한 시험 32개가 통과했다. 요청 경로의 실제 HTTP와 계획 판정은 정상 동작했다. 시험용 이미지의 Docker 내장 헬스체크는 일부 관측에서 3초 시간 초과로 `unhealthy`였다. Docker 내장 헬스체크 실패 원인의 운영 자격 검증 및 클라우드 컷오버는 남아 있다.

## 고정 진입점 전환

[HAProxy 전환 설정](../../infra/linux-vm/haproxy-cutover.cfg)은 사설 준비 확인 포트와 별도로 고정 HTTPS 사용자 진입점을 둔다. 실행 설정의 `route.kind`로 `haproxy_map`을 고르면 기존 PostgreSQL 실행기가 동일한 `commit_route` 단계에서 이 진입점을 사용한다. 등록 필드는 `map_file`, `runtime_map`, `socket_path`, 정확히 두 업무 경로와 HAProxy backend 이름을 연결하는 `sides`, 실제 HTTPS 응답의 앱 표지를 확인하는 `probe`다. 디스크와 HAProxy가 같은 map 파일을 보도록 한다. 초기 파일은 `active source_app` 한 줄과 줄바꿈을 포함한다.

관리 소켓은 전용 프로세스의 Unix 소켓이며, 네트워크에 게시하지 않는다. 디스크 map을 내구성 있게 교체한 뒤 HAProxy 메모리에 적용한다. 디스크 값, 런타임 값, 실제 사용자 URL에서 새로 받은 두 응답이 일치할 때만 전환을 확인한다. 두 값이 갈리면 어떤 경로가 활성인지 미확인으로 기록하고, 자동 요청으로 선택을 다시 덮어쓰지 않는다. 운영자는 기존 단일 writer와 승인된 방향을 재검증한 뒤 호스트에서 복구한다. HAProxy Runtime API 변경 자체는 메모리에만 반영되므로, 재시작 이후에도 읽을 디스크 map이 필요하다. [HAProxy Runtime API](https://www.haproxy.com/documentation/haproxy-runtime-api/)

Linux VM 등록에 이미지 내장 헬스체크가 있으면 실제 엔진 상태와 독립 HTTP 응답이 둘 다 통과해야 준비 완료로 판정한다. 실행 프로세스 시작 시간을 포함하는 Docker 외부 헬스체크 제한을 10초로 늘렸고, 컨테이너 내부 애플리케이션의 HTTP 제한은 이미지 설정대로 유지했다. 새 작업자용 최신 VM 관측에는 `engine_health` 상태가 포함된다.

`SOVA_TEST_LINUX_CUTOVER=1`을 추가하면 두 독립 PostgreSQL 서버와 두 주문 앱에 실제 쓰기를 발생시킨다. 원본 쓰기를 차단하고 데이터·시퀀스를 비교한 뒤 대상 writer를 열고 실제 URL을 전환한다. 프록시를 재시작해 대상이 유지되는지 확인하고, 대상에서 생긴 주문을 원본에 복사하여 복귀한 뒤 프록시를 다시 재시작한다. 실습 드라이버의 효과 관측과 제품의 운영 승인 실행은 별도로 기록한다. 샘플에서 AWS 쪽 원본은 승인된 TLS 터널의 로컬 주소로 들어오며, HAProxy가 원본 인증서의 CA와 호스트명을 확인한다.

### 개인 AWS 인수 준비

개인 계정과 서울 리전에서 재사용 가능한 Sova 이전·자격 시험 EC2가 없는 것을 조회했다. AWS 공식 ARM64 AMI 조회와 개인 출발지 Terraform 사전 계획은 통과했다. 계획은 새 자원 18개를 제안하며 EC2 1개가 포함된다. 기존 자원 변경·삭제는 0개다. 계획은 적용하지 않았다.

다음 AWS 시험은 해당 실행의 전용 SSM 역할과 제한된 터널로 원본 앱·DB를 연결한다. 기존 EC2 Instance Connect 역할은 없는 상태다. AWS 앱 인증서 CA·호스트명과 DB `verify-full` 확인, 두 방향의 업무 쓰기 시험, 시험 자원 정리를 같은 실행 기록에 묶어야 한다. 이 문서의 로컬 전환 실측은 AWS 통합 자격에 합산하지 않는다.

### 2026-12-05 로컬 전환 실측

- 개인 Linux arm64 엔진에서 서로 다른 두 PostgreSQL 서버와 서로 다른 DB TLS 인증서를 사용했다. HAProxy는 원본 앱 TLS를 확인했고, 사용자 요청은 같은 HTTPS 진입점으로 전환·복귀했다.
- 전환·복귀에서 이전 writer를 우회해 보내는 시험 주문 두 건은 모두 거부됐다. 목적지의 새 주문과 멱등 키가 복귀한 원본에서 보존됐고, 최종 주문은 고유 키 4개였다. HAProxy를 목적지 상태와 복귀 상태에서 각각 재시작해 같은 경로가 유지되는 것을 확인했다.
- 단일 실측의 쓰기 정지 시작부터 경로 확인까지 정방향 1,148ms, 복귀 392ms였다. 이 수치는 로컬 stop-and-copy 시험의 관측값이며 운영 트래픽에서 측정한 중단율과는 별개다.
- Docker 내장 헬스 및 HTTP 검사, 사설 mTLS, 실제 전환과 복귀를 포함한 통합 시험이 통과했다. 최종 단위 시험 1,582개가 통과했고, 실행이 만든 앱·DB·HAProxy·볼륨·네트워크가 제거됨을 확인했다.

### 개인 AWS에서 독립 Linux VM으로 인계하는 시험 실행기

[개인 AWS 출발지](../../infra/personal-journey/aws_native_trial.py)는 실행 전용 EC2와 EC2 Instance Connect Endpoint를 개인 계정에 준비한다. 앱과 PostgreSQL은 EC2 루프백에 바인딩한다. Mac의 루프백에만 연 포트를 Docker Desktop의 Linux VM에서 사용하며, HAProxy는 원본 앱의 CA·호스트명·응답 표지를 확인한다. 작업자는 PostgreSQL `verify-full`과 양쪽 서버 식별자가 서로 다른지 확인한다. 목적지에 Kubernetes는 필요하지 않다.

실행하려면 위 로컬 시험 입력에 `SOVA_TEST_AWS_NATIVE_ARTIFACTS`를 아직 없는 비공개 디렉터리로 지정하고, `PYTHONPATH`에 `infra/personal-journey`를 포함한다. 기존 EC2 Instance Connect 서비스 역할이 없는 계정에서 승인된 시험에 한해 `SOVA_TEST_AWS_NATIVE_ALLOW_TEMPORARY_EICE_ROLE=1`을 사용한다. 실행기는 계정과 전용 태그를 재확인한 뒤 자원을 생성한다. AWS 사용 요금이 발생할 수 있다.

성공이나 실패 뒤에는 실행 소유의 자원과 이 실행이 만든 임시 역할을 정리하고 부재를 다시 조회한다. 중단으로 정리 확인이 남았다면 `python infra/personal-journey/aws_native_trial.py --cleanup-only <비공개 실행 디렉터리>`로 동일 실행의 자원만 재조정한다. 운영 대상 변경, 퍼블릭 진입점, 지속적인 부하 및 제품 운영 승인 경로는 이 시험과 별도로 검증한다.

### 2026-12-05 개인 AWS 실측

| 검사 | 결과 |
| --- | --- |
| 환경 | 개인 AWS 서울의 Debian EC2 출발지 → Mac의 독립 Linux arm64 VM 목적지 → 동일 AWS 출발지 |
| 전송·데이터 | 사설 연결 양쪽에서 앱 응답 표지와 TLS를 검증했다. 두 DB의 신원이 서로 다르고, 전환·복귀 때 테이블 내용과 시퀀스가 일치했다. |
| 정방향 | 단일 HTTPS 테스트 진입점에서 AWS 주문을 VM으로 가져왔다. 쓰기 차단을 시작한 시점부터 진입점 재검증까지 5,151ms였다. |
| 복귀 | VM에서 신규 주문을 생성하고 재전송으로 같은 결과를 확인했다. AWS 복귀 뒤 같은 주문을 조회했고, 최종 고유 주문 4개가 보존됐다. 같은 기준으로 5,239ms였다. |
| 이전 writer 차단 | 각 방향에서 쓰기를 넘긴 직전 writer의 직접 요청을 시험한 결과 두 건 모두 거부됐다. |
| 재시작 | HAProxy를 VM 선택 후와 AWS 복귀 후 각각 재시작했고, 두 경우에 기록된 경로와 실제 주문 조회가 유지됐다. |

표본은 고정된 소량 주문을 대상으로 한 정지·복사 시험이다. 두 측정 구간 모두 5초를 넘었고, 지속 부하에서의 가용성·장애 복구 SLO와 제품 승인 워크플로우의 운영 인수는 별도 검증이 필요하다. 로컬 경로의 재시험과 변경 영향 단위 시험 63개도 통과했다.

실제 AWS 시험은 479.20초 만에 통과했고, 별도 인벤토리 조회에서 해당 실행의 EC2, EBS, 접속 엔드포인트, 게이트웨이, 서브넷, 보안 그룹, VPC가 모두 0개였다. 임시 EC2 Instance Connect 역할의 부재도 확인했다. 로컬 시험 자원은 fixture가 제거하고 재조회했다.

### 2026-12-12 Linux VM 경로 재검증

`9d1fc82`로 독립 Linux arm64 엔진에서 두 TLS PostgreSQL과 실제 HAProxy 진입점을 구성했다. 순방향 쓰기 차단부터 경로 확인까지 539ms, 복귀는 943ms였다. 두 방향에서 이전 writer의 직접 쓰기는 거부됐고 목적지의 새 주문을 원본으로 복귀시킨 뒤 고유 주문 4건을 확인했다. HAProxy의 전환·복귀 상태는 재시작 후에도 유지됐다.

네트워크를 끈 별도 PostgreSQL로 논리 백업을 복원해 세 테이블과 시퀀스를 대조했다. 이전 대상 VM 앱이 재시작해 헬스가 회복된 뒤에도 복귀한 원본의 쓰기 권한을 가져가지 못했다. 이 경로는 고정 표본의 로컬 정지·복사 시험이다. 실행이 소유한 컨테이너·네트워크·볼륨의 제거를 확인했다. 원문은 `local-dev-records/sova-native-vm-parity-repeat-dec12-rD4cVF`이며 목적지 비교표의 SHA-256은 `0ffb3c523ef705e41e5e4666bd5d36c15f1e0067d3959f807216a735abec8991`다.

### 독립 Linux 컨테이너의 상담 앱 확인

`9e9eda9`의 상담 앱 이미지를 잠긴 패키지 저장소로 오프라인 빌드했다. 비루트 ARM64 컨테이너와 PostgreSQL을 내부 Docker 네트워크에서 실행했다. 앱 포트는 호스트에 공개하지 않았으며 인증서 이름을 검사하는 PostgreSQL TLS를 사용했다.

고객 두 명과 상담원 로그인을 확인했다. 같은 키의 채팅 요청을 두 번 보내도 DB에는 한 건과 감사 기록 한 건만 남았다. 다른 고객의 로그인 정보와 올바른 요청 보호 헤더로 같은 방을 조회하면 403이었고 익명 조회도 거부됐다. 첨부의 응답 바이트를 원본과 대조했고 앱 재시작 뒤에도 채팅과 감사 행을 읽었다. 첨부는 시험용 임시 볼륨을 사용해 재시작 보존 판정에서 제외했다. 첫 실행은 정상 첨부 조회 요청에 보호 헤더가 빠져 실패했다. 재실행은 양쪽 고객 모두 유효한 헤더로 시험했다.

컨테이너·볼륨·네트워크·별도 이미지 태그가 제거된 것을 확인했다. 원문은 `local-dev-records/sova-consultation-oci-retry-dec12-gOBhol`에 있으며 보고서 SHA-256은 `dbbed4acf91f3a0875a936802969c35666eb91c888d250bd90e1821cadcdc637`다.
