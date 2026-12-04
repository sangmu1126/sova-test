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
