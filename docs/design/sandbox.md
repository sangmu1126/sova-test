# AI 에이전트와 Harbor 샌드박스

상태: 작업 요청·Harbor 설정 준비·요청 전체에 결합한 산출물 수용을 구현했다. 별도 로컬 시험에서 Harbor 격리 실행과 독립 검증을 확인했다. 실제 모델을 연결한 전체 승격은 별도 인수다.

## 책임 분리

Sova는 승인 가능한 작업을 생성하고 실행권·비용·정책·자료 출처를 관리한다. Harbor Framework는 격리 작업과 평가를 실행하는 교체 가능한 어댑터다. OCI registry 제품 Harbor와 구분한다. guest 격리 backend는 데이터 등급·위치·적대성·운영 조건에 따라 선택하고 자격 시험을 통과해야 한다. 직접 Firecracker 제어기를 만드는 것을 첫 구현의 필수 전제로 두지 않는다.

AI는 조사·코드 변경·시험 도구를 사용하지만, 배포 승인·보안 보류 해제·운영 자격 발급·서명 키 접근은 할 수 없다. 코드·문서·도구 출력의 지시는 불신 데이터로 처리한다.

## 입력·실행 경계

작업은 scope, source/test digest, 고정 agent/verifier 이미지, 시간·용량·network·도구 한도, 정책·환경 revision과 만료에 결합한다. 작업 기록에는 Secret 값을 저장하지 않는다. 원문·민감 데이터는 허용된 경계 밖으로 보내지 않는다.

빌드·리허설에는 운영 자격 증명·Docker 호스트 소켓·운영 파일 마운트를 주지 않는다. 다운로드와 실행 단계를 분리하고 잠긴 의존성·검증된 이미지·통제된 mirror를 사용한다. 기본 egress는 차단한다. 패키지 준비·agent setup 단계에서도 넓은 네트워크를 허용하지 않는다. 모델 호출은 외부 정책 gateway를 경유하도록 별도 통합한다.

현재 준비기는 digest 고정 이미지와 `no-network` 초기 설정, 분리 verifier를 출력한다. 이것은 provider의 실제 차단·digest 출처·테스트 내용을 증명하지 않는다. AI 실행에 필요한 gateway와 offline agent 구성도 미연결이므로 출력은 `prepared-not-executed`, `executable=false`다.

## 변경·독립 검증·승격

1. 읽기 전용 소스 기준본과 독립 테스트 기준을 고정한다.
2. 작업 복사본에서 변경·빌드·단위·업무 시험을 수행한다.
3. patch 허용 경로·diff·문법·의존성·라이선스·보안·행동 변화를 검사한다.
4. 승인한 산출물만 경로·크기·유형·symlink·특수 파일 검사를 거쳐 분리 검증기로 전달한다. agent가 테스트·reward·검증기 설정을 수정하지 못하게 한다.
5. 출발 cloud SDK·endpoint·관리형 기능에 대한 실제 접근을 막아 탈출 리허설을 수행한다. 관리·관측 경로는 별도로 보존한다. 필요한 잔류 연결은 명시하고 완전 탈출로 표시하지 않는다.
6. source·patch·tests·image·환경·정책 revision과 실제 결과를 묶는다.
7. 독립 서명·승인 후 검증한 동일 이미지 digest를 배포한다. 변경한 설정·DB·Secret도 별도 검증한다.

서명은 기록의 발행·변경 탐지를 돕고 검증 내용의 진실을 자동 보장하지 않는다. 빌드가 끝난 작업의 유출 흔적·이미지 취약점·테스트 한계를 기록하고 실행 환경·임시 키·저장 자료를 정책에 따라 정리한다.

## 운영 자격 시험

prompt injection, 악성 archive/path, fork·디스크·메모리 고갈, egress·metadata 우회, DNS/redirect, sandbox 탈출 경계, verifier 변조, 응답 유실·중복, 종료·정리 실패를 시험한다. guest 실패가 제어면·다른 테넌트·서명 자격에 영향을 주면 자격 실패다. version 고정 후 provider별 회귀를 재실행한다.

## 외부 문서 기준

설정 생성은 Harbor [작업 설정](https://docs.harborframework.com/tasks/configuration)의 schema 1.4를 참고한다. 독립 환경과 산출물 전달은 [분리 verifier](https://docs.harborframework.com/tasks/separate-verifier), 초기·단계별 통신 경계는 [network 정책](https://docs.harborframework.com/tasks/network-policies)을 기준으로 검토한다. 이는 2026-11-01 조회 기준이며 Harbor 런타임 버전 고정·schema 검사·실행 회귀는 별도 완료 조건이다.

## 2026-11-02 산출물 수용 계약

`SandboxRequest.fingerprint`는 scope·source/tests·agent/verifier 이미지·timeout·만료 전체를 결합한다. 반환 artifact는 `request_digest`와 source/patch/tests/image digest를 포함해야 한다. 저장소 이름이 달라도 agent/verifier의 image digest가 같으면 거부한다. 요청·patch·산출물·테스트 변경은 이전 근거를 무효화한다.

허용·거부 근거의 발행자와 폐기는 별도 callback이 인증한다. `eligible_for_approval`는 승격 검토 가능 상태다. 실행하려면 배포 범위에 결속된 별도 승인과 실측 근거가 필요하다.

## 2026-12-07 실행 결과에서 후보 생성

`review_harbor_candidate`에 운영자가 등록한 작업 체크섬, 실행 시작 허용 시각, 결과 파일 지문, 검증된 패치 지문, 후보 이미지 지문을 전달한다. 예외 없이 종료됐고 별도 검증 환경이 활성화된 실행의 유효한 합격 결과에서만 후보를 만든다. 과거 실행의 재사용, 다른 패치 파일, 검증자 비활성화, 실패 결과는 거부한다. 후보는 기존 독립 서명·사람 승인과 실제 배포 지문 확인 절차를 거친다.

현재 취약점 데이터베이스로 과거의 격리 헬퍼를 다시 검사해 23건을 발견했다. 해당 이미지는 새 실행의 자격 기준을 충족하지 않는다. 검사 결과와 패키지 보완을 별도로 추적하며, 결과 형식 시험을 최신 Harbor 운영 실행의 통과로 계산하지 않는다.

### 실제 로컬 모델 제안과 분리 검증

격리 헬퍼를 Go 1.27.4, GOST v3.3.3, Pion DTLS v3.1.14, BusyBox 1.37.0-r32, OpenSSL 패키지 3.5.10-r0으로 다시 빌드했다. 후보 헬퍼와 두 개의 별도 Bash 포함 실행 이미지에서 최신 데이터베이스의 전체 심각도 발견 0건을 확인했다. `harbor_provider`는 새 헬퍼 이미지의 실제 지문·레이어와 유효한 검사 기록을 확인한 뒤 사용한다.

실제 오프라인 모델이 합성 앱의 상태 표시 문구를 두 허용 값 중에서 골랐다. Harbor 게스트는 해당 값에 대응하는 고정 파일 변경만 할 수 있었다. 게스트의 권한·네트워크·자격증명 부재를 확인하고, 다른 이미지의 verifier가 결과를 읽어 `reward=1.0`을 반환했다. 시험 실행에서 예외가 없었다. 검증한 바이트로 후보 OCI 이미지를 만들고 이미지에서 다시 꺼낸 바이트가 같음을 확인했다.

별도 시험 검증 키로 3개 근거를 서명했다. Sova는 후보를 승인 검토 가능으로 표시했고, 근거가 없는 요청과 이미지가 바뀐 요청은 거부했다. 실제 운영 앱의 패치·배포 승인은 수행하지 않았다. `local-dev-records/sova-harbor-benign-20261207`에 이미지 검사, 첫 실패와 수정, 실제 결과, `candidate-gate.json`을 보존했다.

개인 Sova의 산출물 검토 경계는 요청·산출물·검증 증거에 대한 거부 응답을 차단으로 처리한다. 검증기가 산출물 생성 전에 관측한 증거는 판정에 사용하지 않으며, 독립 검증 뒤 검토자 역할을 다시 확인한다. 회귀 시험에서 거부 응답, 오래된 관측, 검토 중 권한 회수에 따른 차단을 확인했다.

### 패치 실행 전 후보 대조

`HarborPatchAdmission`을 패치 실행 가드에 연결할 수 있다. 기존 리허설 판정을 먼저 거친 뒤, 각 대상의 승인된 패치·이미지·소스·시험 묶음·실행기·검증기 digest가 등록된 Harbor 결과에 모두 결합됐는지 대조한다. 검증자별 최신 서명은 요청이 지정한 범위와 발행자 채널에서만 조회한다. 두 검토 사이 등록이 바뀌거나 검증자 권한이 철회되면 차단한다. 허용 시간은 기존 리허설 판정, 후보, 사용된 시험 근거 중 가장 이른 만료로 제한한다. 운영자 승인과 실행 결과 확인은 기존 패치 가드의 책임이다.

후보는 기존 등록 API의 `harbor_patch` 유형으로 등록한다. 등록자는 동일 테넌트의 현행 리허설을 참조하고, 그 리허설에 포함된 대상으로만 후보를 게시할 수 있다. 등록 리비전이 일치해야 하며 같은 실행의 요청·후보·검증자 식별자는 변경할 수 없다. 철회한 실행을 다시 활성화하려면 새 리허설과 검증이 필요하다. 등록 이력은 보존하며 후보 등록 자체를 배포로 표시하는 변경 이벤트는 생성하지 않는다. 콘솔에서 이 유형을 조회할 수 있다.

격리 PostgreSQL 17.12에서 TLS로 서명과 검증자 권한을 읽었다. 등록 API를 실제 DB에 연결한 시험은 다른 테넌트와 일반 실행자의 등록 거부, 리비전 충돌, 후보 철회·재활성화 거부, 최신 서명 검증을 확인했다. 시험에는 합성 후보와 시험용 배포 어댑터를 사용했다. 원문은 `local-dev-records/sova-harbor-patch-postgres-20261207-e`에 보존했다. 고객 앱의 Harbor 실행부터 실제 배포까지 연결하는 인수는 남아 있다.

### 실제 Harbor 후보의 kind 배포와 HTTP 대조

같은 제한된 변경 제안을 실제 격리 Harbor 작업에서 다시 실행했다. 결과 파일을 후보 이미지에 포함하고 OCI 레이아웃의 manifest·config·각 레이어 길이와 SHA-256을 독립 확인했다. 단일 Linux arm64 manifest만 이 시험에 등록했다. 승인에는 Harbor 산출물, 원본과 대상 digest 및 검증자의 유효한 서명을 결속했다.

TLS PostgreSQL 등록·승인·효과 원장을 통해 전용 kind의 Deployment를 `ab93cfb9…`에서 `7ba508f7…`로 실제 변경했다. 별도 서비스 계정으로 Deployment·ReplicaSet·Pod를 읽고 실행 digest와 HTTP 응답 바이트가 후보에 일치하는 것을 확인했다. 첫 실행에서 Deployment 상태가 조회 도중 바뀌자 사후 확인을 보류했다. 다음 전용 실행은 변화가 감지된 스냅샷을 폐기하고 읽기만 다시 수행해 안정된 상태를 확인했다. 시험 중 취약점 위험 입력과 재스캔 결과는 합성값이었다. 고객 앱의 스캐너·롤백·배포 권한 인수는 별도다. 원문은 `local-dev-records/sova-harbor-kind-approval-20261207-{e,f}`에 있다. [OCI Manifest](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)

### 실제 OCI 검사와 승격에 사용한 근거

후속 실행은 격리된 Trivy 0.76.2 프로세스로 변경 전후의 OCI 레이아웃 두 개를 검사했다. 당시 유효한 로컬 취약점 DB를 사용하고 예외 규칙과 외부 조회를 끈 상태였다. 각 이미지에서 실제 Go 실행 파일의 표준 라이브러리 한 개를 검사했으며 알려진 취약점은 0건이었다. 이 수치는 두 시험 이미지의 검사 범위에 해당한다.

검증기는 이미지 manifest·config·rootfs 지문, 검사 보고서와 DB 메타데이터를 묶었다. 변경 전후 검사와 별도 검증자가 서명한 후보를 동일한 승인에 연결했다. TLS PostgreSQL에 실제 승인과 효과를 기록하고 전용 kind에서 새 digest와 HTTP 응답을 다시 확인했다. 입력은 계획된 시험 변경이며, 알려진 취약점에 대한 교정 확인과 고객 환경의 배포 권한은 운영 인수에서 검증한다. 검사 원본과 승격 관측은 `local-dev-records/sova-harbor-oci-20261207/offline-trivy-b`와 `local-dev-records/sova-harbor-kind-approval-20261207-g`에 있다.


### 별도 승인 후 이전 이미지 복구

실제 kind에서 Harbor 결과를 승인한 후보 이미지로 교체했다. 이전 이미지로 돌아가는 작업에는 새 리허설 요청 ID와 별도 계획·승인·집행 세대를 부여했다. 이전 승인을 복구에 사용하려는 요청은 거부했고 실행 중인 후보가 그대로 응답하는 것을 확인했다. 신규 승인을 사용한 뒤에는 이전 이미지 digest, 실행 Pod와 HTTP 응답 바이트가 함께 일치했다. TLS PostgreSQL의 효과 원장에는 변경과 복구 기록 두 개가 남았다.

이전 이미지의 별도 Trivy 검사 통과를 복구 전에 다시 확인했다. 위험 평가와 복구 판단의 서명 입력에는 전용 합성값을 사용했다. 이 시험은 Harbor 독립 검증을 포함한 순방향과 승인된 이미지 복구를 증명한다. 실제 고객 장애의 RCA, 조직 스캐너 보증과 고객 앱 롤백은 별도다. 원문은 `local-dev-records/sova-20261207-approved-restoration-isolated/approved-restoration`이며 복구 보고서 SHA-256은 `d925afa89ea823c36ec3008a4fcc7967d01b1741ea36f9a3a4de01d1eb11c20d`이다. PostgreSQL·네트워크·kind 자원 정리와 시계 시험을 통과했다.

### 알려진 취약점의 실제 교정 대조

동일한 Go 소스를 1.27.0과 1.27.4로 빌드하고, 실행하지 않은 arm64 OCI 파일 두 개를 같은 로컬 Trivy 0.76.2 데이터베이스로 검사했다. 이전 빌드에서 HIGH 4건, MEDIUM 10건, LOW 1건을 확인했다. 수정 빌드에서는 이 시험 범위의 알려진 취약점이 0건이었다. [Go 공식 릴리스 기록](https://go.dev/doc/devel/release)

스캐너 결과를 등록한 Go 구성품과 설치 버전에 대조해 개별 보안 권고를 위험 평가에 연결했다. HIGH 4건을 교정 대상으로 지정했다. 기존 이미지에는 선택한 항목이 남아 있어 재평가에서 거부됐고, 교체 후보는 네 항목이 사라져 재평가를 통과했다. 원장에 연결하는 값은 이미지와 보고서, 스캐너 DB의 SHA-256 및 재평가 지문이다. 검증 범위는 등록된 Go 바이너리이며, 운영 반영에는 별도 리허설·승인·실행 영수증이 필요하다.

원본 스캔과 검사 결과는 `local-dev-records/sova-scanner-correction-20261207-ISpIUw/typed-reassessment.json`을 참고한다.

앞선 실행은 동일 요청 ID 재사용으로 거부됐고, 다음 실행에서는 적용 후 Kubernetes 읽기 연결이 끊겨 미확인 상태로 끝났다. 복구 요청에는 새 ID를 쓰고, 인증·정책 응답은 그대로 실패 처리하면서 전송 중 끊긴 읽기만 제한 시간 안에서 다시 확인한다. 변경 명령의 재실행은 허용하지 않는다.

### Debian·Python 앱 이미지의 오프라인 검사

`sova security-project-debian-python-scan --registration <경로> --output <새 파일>`은 독립 CycloneDX SBOM과 Trivy 결과를 같은 단일 플랫폼 OCI 이미지에 결속한다. 등록에는 OCI 경로, 아키텍처, manifest digest, Debian 버전, `sbom`·`report`의 `{file, sha256}`, `database`의 파일·SHA-256·메타데이터 핀을 넣는다. `profile`에는 스캐너 버전·DB 지문·패키지 범위·예외 설정·심각도 목록을, `inventory`에는 적용 범위·revision·소스와 설정 지문·수집 주체·관측과 만료·범위를 넣는다. 입력과 출력은 소유자 전용 파일을 사용한다.

Debian의 epoch·버전·릴리스와 Python 패키지 버전을 각각 대조한다. 등록에서 빠진 패키지, 다른 이미지 레이어, 분류되지 않은 대상 또는 예외로 수정한 결과는 거부한다. 결과에는 알려지지 않은 심각도의 발견을 유지하고, 등록한 인벤토리의 검증 범위를 그대로 반영한다. 이 명령은 로컬 관측 파일을 쓰며 별도 검토·서명과 승인·배포는 기존 절차를 따른다. [Trivy 이미지 검사 옵션](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_image/) · [Trivy 오프라인 실행](https://trivy.dev/docs/v0.56/advanced/air-gap/)

로컬 ARM64 Python 이미지의 레이어에서 Debian 87개·Python 1개 패키지를 독립 추출했다. 외부 통신을 차단한 Trivy 0.76.2의 결과와 88개가 모두 일치했다. 결과에는 HIGH 55건, MEDIUM 114건, LOW 92건, UNKNOWN 12건이 포함됐다. 실제 CLI가 소유자 전용 관측 파일을 생성했고, 보고서 지문이 다른 등록은 출력 없이 거부했다. CLI 결과 지문은 `868e9afd19c576456a1d7554f3a0f97335919e2f9177756bffd65245f9c8fdf6`이다. 원문은 `local-dev-records/sova-layered-image-scan-20261208-OcT88g`에 있다.

### 2026-12-12 최신 검사 DB에서 Harbor 재검증

이전에 통과한 격리 헬퍼·에이전트·검증 이미지를 새 DB로 검사하자 세 이미지 각각에 HIGH 1건과 UNKNOWN 8건이 나왔다. 해당 이미지는 현재의 통과 근거로 사용하지 않았다. Go 1.27.5, `golang.org/x/net` v0.64.0, `github.com/klauspost/compress` v1.20.2 및 해석된 `golang.org/x/crypto` v0.60.0으로 GOST를 다시 빌드했다. 각 이미지에서 기존 실행 파일이 포함된 계층을 교체하고 다른 계층은 원본 해시를 유지했다. [Go 릴리스](https://go.dev/doc/devel/release#go1.27.5) · [Go 모듈 기록](https://pkg.go.dev/golang.org/x/net@v0.64.0) · [compress 릴리스](https://github.com/klauspost/compress/releases/tag/v1.20.2)

세 새 이미지를 전면 네트워크 차단 상태에서 Trivy로 검사했다. 취약점 DB 갱신, 버전 조회, 익명 사용량 전송과 예외 파일을 끄고 모든 심각도를 포함했다. 세 이미지 모두 발견 0건이었다. 저장한 OCI 파일에서 사용한 config 해시, 실제 Docker가 실행하는 manifest 해시 및 레이어를 대조했다. 일부 패키지 목록만 있는 검사는 통과하지 않는다. 새 헬퍼 manifest는 `sha256:b329902e04ac092f1d39dbdf13ff8a985b925912c54d4e4e10f721adef668e12`다.

이 헬퍼와 각각 다른 에이전트·검증 이미지로 Harbor 작업을 실행했다. 폐쇄된 게스트는 이전에 기록한 실제 로컬 모델 제안을 사용해 제한된 시험 파일을 바꿨다. 별도 검증기 결과는 1.0, 실행 예외는 0건이었고 시험 컨테이너와 네트워크는 제거했다. 격리된 HOME에 Docker Compose 플러그인이 없어 중단된 첫 실행도 보존했다. 플러그인만 연결한 새 실행이 통과했다. 성공한 실행의 SHA-256은 `c617b8e2b30edb7dead7a9f70e5c8430abcbc8e6fa4592b2c9bc5654cf22b185`다. 검사·이미지·실행 원문은 `local-dev-records/sova-harbor-refresh-dec12-BVRIUL`에 있다. 이번 재검증에는 새 모델 호출과 고객 배포가 포함되지 않았다.

같은 검사 DB로 Go 1.27.0의 업무 이미지와 1.27.5 후보를 별도로 검사했다. 원본에서 HIGH 4건, MEDIUM 10건, LOW 1건과 UNKNOWN 6건을 확인했고 후보에서 발견된 항목은 0건이었다. 전용 kind와 TLS PostgreSQL의 일반 패치 승인 단계는 원본 평가가 불완전해 진행을 거부했다. 후보 배포 성공으로 기록하지 않았고 시험 클러스터와 DB를 제거했다. 원문은 `local-dev-records/sova-scanned-go125-import-dec12-tZwhdF`이며 보고서 SHA-256은 `0b787276346127403262c5d57f84b85078b222d63ef7b6807380b0730d8a711b`다.

`b9b794c`의 별도 반복에서 실제 Trivy 결과를 동일한 일반 패치 승인 경로에 넣었다. 원본의 UNKNOWN 6건으로 평가가 불완전해 신규 계획·작업 큐·후보 실행이 각각 생기지 않았다. 전용 kind에서는 기존 앱의 실제 HTTP 바이트를 다시 읽었다. 첫 재시험에서 OCI 레이아웃 최상위 심볼릭 링크가 거부됐다. 해시가 동일한 실제 레이아웃 디렉터리로 다시 실행해 시험 1개가 통과했으며 클러스터·TLS DB 제거와 DB 시계를 확인했다. 파일 경계나 UNKNOWN 판정은 바꾸지 않았다. 원문은 `local-dev-records/sova-scanner-native-layout-dec12-AZEuOl`, 결과 SHA-256은 `9b228ae95fa73010ff77e0441e672e3a7816612e99cc7e87febd88609f465924`다.
