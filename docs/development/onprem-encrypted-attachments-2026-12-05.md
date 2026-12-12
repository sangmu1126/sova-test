# 온프렘 첨부파일의 암호화와 인계

기존 상담 앱의 업로드·다운로드 API로 온프렘 S3 호환 저장소를 사용한다. AWS 배치는 기존 S3·KMS 구성을 사용하며, 고객 환경은 별도 OpenBao Transit 키를 사용한다.

## 보호 경로

```text
인증된 상담 앱 → 객체별 암호화 → S3 호환 저장소
                 OpenBao Transit    암호문 + SHA-256

다운로드 → 업무 권한·DB 기록 확인 → SHA-256 확인 → OpenBao 복호화
```

- 앱은 고객의 Transit 키 하나에서 암복호화만 한다. 앱에 키 생성·내보내기·회전·삭제 권한을 부여하지 않는다.
- 암호화는 테넌트·앱과 첨부 ID에 결속된다. 다른 ID나 앱에 복사한 암호문으로 접근하면 복호화가 거부된다.
- 객체 저장소에는 암호문만 전달한다. 저장소가 반환한 암호문의 길이·해시를 확인하고, 앱이 DB의 평문 길이·해시를 다시 확인한다.
- 조건부 저장으로 동일 ID를 보호한다. 같은 내용을 재시도하면 기존 값을 유지하고, 다른 내용을 보내면 충돌로 처리한다.
- 두 서버는 각각 명시한 HTTPS 주소와 CA에 연결한다. OpenBao 토큰은 매 요청에 전용 파일에서 다시 읽어 교체를 반영한다. S3 자격 파일은 앱 프로세스가 시작할 때 읽는다. 키 서비스나 저장소 접근에 실패하면 업무 API가 오류를 반환한다. [OpenBao Transit API](https://openbao.org/docs/next/api/secret/transit/) · [AWS S3 조건부 저장](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

## 구성

앱 설정 `CONSULTATION_OBJECT_BACKEND=onprem-s3`를 명시한다.

| 설정 | 값 |
| --- | --- |
| `CONSULTATION_ONPREM_S3_ENDPOINT`, `CONSULTATION_ONPREM_S3_CA_FILE` | 고객 S3 주소와 서버 인증서를 검증할 CA |
| `CONSULTATION_ONPREM_S3_ACCESS_FILE`, `CONSULTATION_ONPREM_S3_SECRET_FILE` | 지정 버킷과 접두 경로만 허용하는 키 파일 |
| `CONSULTATION_ONPREM_S3_CREDENTIAL_FILE` | 재시작 없이 갱신할 두 키를 함께 담은 버전 1 JSON 파일. 기존 두 파일 변수 대신 사용 |
| `CONSULTATION_S3_REGION`, `CONSULTATION_S3_BUCKET`, `CONSULTATION_S3_PREFIX` | 해당 게이트웨이의 서명 리전, 실제 버킷과 경로 |
| `CONSULTATION_TRANSIT_ENDPOINT`, `CONSULTATION_TRANSIT_CA_FILE` | 고객 OpenBao 주소와 CA |
| `CONSULTATION_TRANSIT_MOUNT`, `CONSULTATION_TRANSIT_KEY`, `CONSULTATION_TRANSIT_SCOPE` | Transit 마운트, 앱별 AES-GCM 키, `tenant/application` |
| `CONSULTATION_TRANSIT_CLIENT_PEM_FILE` | mTLS를 사용하는 경로의 앱 전용 인증서 체인과 키. 운영자가 관리하는 절대경로의 UID 일치·0600 일반 파일 |
| `CONSULTATION_TRANSIT_TOKEN_FILE` | 앱 키의 암복호화만 허용하는 단기 토큰 파일 |

앱과 동일 UID의 전용 볼륨에 권한 0600인 일반 파일을 제공한다. 토큰 갱신 시 파일을 원자적으로 교체한다. S3의 기존 두 파일 방식은 새 앱 프로세스에서 교체한 값을 읽는다. 운영 적용 전에는 고객의 워크로드 인증 발급, 볼륨 권한, egress 및 저장소 정책을 실제 환경에서 검증한다.

S3 무재시작 회전을 사용할 경우 운영자는 동일 버킷과 접두 경로에만 허용한 새 저장소 신원을 먼저 발급한다. 절대 경로에 `version` 정수 `1`, `access_key`, `secret_key`를 담은 파일을 원자적으로 교체한다. 다음 읽기·쓰기는 새 SDK 클라이언트를 쓰고, 진행 중인 응답을 끝낸 뒤 이전 클라이언트를 닫는다. 새 자격으로 기존 첨부 읽기와 새 첨부 쓰기를 확인한 뒤 저장소에서 이전 자격을 회수하고 거부를 확인한다. 파일을 읽을 수 없거나 형식이 틀리면 요청을 보류하며 이전 자격으로 대신 보내지 않는다.

2026년 12월 12일 `17d5a05`의 실제 Versity·HTTPS·mTLS OpenBao에서 3개 시험이 통과했다. 같은 앱의 저장소 객체로 새 자격에 전환했고, 기존 첨부와 교체 뒤에 쓴 새 첨부를 모두 읽었다. 저장소의 이전 자격은 직접 조회에서 403을 받았다. 잘못된 자격 파일은 요청을 보류했고, 올바른 파일을 복원하면 다시 읽혔다. 단위 시험에서는 전환 중인 이전 응답이 끝난 뒤에 클라이언트가 닫히고, 누락·잘못된 권한·심볼릭 링크·중복 필드에서 저장소나 Transit을 호출하지 않음을 확인했다. 전용 저장소 컨테이너와 볼륨을 제거했다. 원문은 `local-dev-records/sova-attachment-credential-rotation-dec12-2Nqtm0`이며 결과 XML의 SHA-256은 `1418b6208206465f5ce90801154a8d9e56797f9d9346741aa0820cbd18021ead`이다.

`057c7cd`의 실제 TLS PostgreSQL·Versity·OpenBao에서 상담 API까지 연결했다. 같은 앱 인스턴스가 회전 전후 기존 첨부를 읽고 신규 첨부 쓰기에 HTTP 200을 반환했다. 다른 방의 접근과 이전 S3 자격은 각각 403이었다. 손상된 자격 파일에서는 API가 일반 503을 반환했고 복원한 뒤 같은 첨부를 읽었다. 두 시험과 DB 시계·시험 자원 정리를 확인했다. 원문은 `local-dev-records/sova-attachment-http-rotation-dec12-C038Zx`이며 보고서 SHA-256은 `efb8f9a97e6de27171f6d6a78565f81be739c4142fd2a8beee65aa07366a7487`이다.

## 첨부 인계

첨부 본문은 PostgreSQL 복제에 포함되지 않는다. `transfer_attachments()`는 앱의 쓰기 잠금과 동일한 기준으로 예상 epoch가 닫혀 있는 동안만 동작한다. DB가 승인한 준비 완료 목록에서 길이·해시를 대조하고, 목적지의 동등한 첨부 어댑터에 저장한 뒤 다시 읽는다.

상담 API는 첨부 1MiB와 JSON 16KiB의 본문 상한을 유지한다. 요청을 받기 시작한 뒤 10초 안에 본문이 도착하지 않으면 HTTP 408로 종료한다. 선언 길이와 받은 길이가 다르면 업무 변경 전에 거부한다. 전용 ASGI 시험에서 느린 본문과 길이 불일치를 확인했다. `1501b4b`로 전용 TLS PostgreSQL을 연결한 상담 앱·관리 스위트 19개가 통과했으며 별도 DB 시계와 자원 제거도 확인했다. 원문은 `local-dev-records/sova-consultation-native-dec12-yRo6SB`에 있고 실행 보고서 SHA-256은 `c04fb8cf40b12ef806583ea6d375dde9470c2e92f6b12fbdf84c0abb3e09d020`이다.

`7021bb0`에서 서로 다른 시스템 식별자를 가진 PostgreSQL 두 대로 상담 데이터를 왕복시켰다. TLS 순방향·역방향 복제와 앱의 암호화 첨부 이동을 같은 흐름에서 검증했다. 순방향에서 첨부 2개를 대조했고, 그중 1개는 쓰기 정지 전에 복사했다. 목적지에서 신규로 받은 첨부를 포함해 복귀에는 3개를 대조했다. 목적지의 저장본이 암호문임을 확인했고, 출발지 객체 저장소를 이용할 수 없을 때도 목적지 앱이 첨부를 제공했다. 복귀 후 업무 테이블 7개를 비교했다.

시험 3개와 양쪽 DB 시계 및 무인증서 연결 거부를 확인했다. 앱은 내부 HTTP 시험 클라이언트가 호출했고 복귀 SQL은 시험 운영자가 실행했다. 운영 컷오버 승인·Edge·고객 가용성은 이 실행에서 판정하지 않았다. 첫 실행에서는 암호화 케이스의 mTLS fixture 등록이 빠져 두 일반 케이스만 통과했다. 재실행의 전용 PostgreSQL·OpenBao·Versity 컨테이너 및 볼륨 정리를 확인했다. 원문은 `local-dev-records/sova-encrypted-consultation-mtls-dec12-OGoVQh`, 실행 보고서와 첨부 이전 결과의 SHA-256은 각각 `ab6c09a89f3b7c58c44cc78b939b8493030c54ee114b71d97394cac4d352d1e8`, `e3199dea44d704127ffc5761420e825f687d74ead3cb06845d36f422baf46e18`다.

요청의 출발지와 목적지는 호출자가 등록한 저장소다. 중간 실패 후 재시도할 때 이미 옮긴 개체는 같은 값으로 검증하고 다른 값이면 멈춘다. 결과에는 비교한 개수와 명세 해시를 남긴다. 라우팅·권한 부여와 운영 승인은 별도 흐름이다. 같은 참조 앱의 순방향과 되돌리기에 적용했다.

## 실행 경계

개발용 게이트웨이와 임시 OpenBao의 결과를 개인 RKE2 운영 적합성으로 승격하지 않는다. 운영 복원, 장기 감사 보존, 다중 노드 장애 조치, KMS 키 폐기 전에 수행하는 데이터 이전은 추가 시험에 포함해야 한다.

## 실측 기록

- 로컬 OpenBao 2.7.3 릴리스의 SHA-256을 확인했다. TLS 연결과 Raft 초기화를 확인한 뒤 파일 감사를 서버 설정에 선언했다. 키 권한 회수, 암호문의 다른 앱·첨부 ID 사용 거부, 새 키 버전 기록과 이전 데이터 읽기, 토큰 원자 교체 후 복구를 확인했다. 감사 파일에 시험 평문과 토큰 원문이 남지 않았다. [OpenBao 공식 릴리스](https://github.com/openbao/openbao/releases/tag/v2.7.3) · [선언형 감사 설정](https://openbao.org/docs/configuration/audit/)
- 실제 PostgreSQL과 HTTPS S3 시험 경로에서 상담 앱의 업로드·다운로드, 다른 상담의 접근 거부, 토큰 철회 후 503, 교체 후 요청 재개를 확인했다. 실제 암호문 저장 직후 SDK 응답 유실을 주입한 경우 같은 첨부 ID를 다시 보내면 기존 암호문이 유지되고 업무 메타데이터가 확정됐다. OTel의 HTTP 응답 상태에 200·403·503이 나타났으며 첨부 평문과 실제 첨부 URL은 들어가지 않았다.
- 브라우저의 일시적 요청 실패는 제한 횟수 안에 같은 첨부 ID와 본문으로 재확인한다. 계속 미확정이면 사용자가 같은 요청을 다시 확인할 수 있다. 이 대기 상태는 현재 탭에만 보관한다.
- TLS PostgreSQL의 동일 클러스터·독립 클러스터에서 순방향과 복귀를 검증했다. 닫히지 않은 소스 epoch에서는 첨부 인계를 거부했다. 검증한 첨부 개수·길이·해시는 승인 근거로 사용할 수 있는 검증자의 별도 서명을 대신하지 않는다.

장시간 시험은 개발용 스토리지 경로에서 별도의 OpenBao와 시험 버킷으로 반복 암복호화를 측정한다. 일시 응답 손실은 성공 횟수에 포함하지 않는다. 화면·유휴 잠자기 방지 시간과 시험 진행 상태는 개인 로컬 실행 기록에서 확인한다.

2026-12-07에는 장시간 시험의 응답 불가를 토큰 갱신·키 회전·쓰기·읽기·권한 확인 단계별로 기록하도록 개선했다. 복구 가능한 전송 실패도 최종 통과 조건에서는 실패로 남긴다. 짧은 사전 시험에서 실제 OpenBao와 ARM64 Versity Gateway의 암호화·복호화·권한 거부를 확인했다. 첫 기동의 macOS 공유 폴더는 확장 속성을 지원하지 않아 전용 Docker 볼륨으로 교체했다. 장시간 실행의 진행 기록은 `local-dev-records/sova-encrypted-soak-20261207/long-window/status.json`에 저장한다. 해당 기록에서 상태가 `passed`로 끝나고 시험 자원 제거를 대조하기 전에는 장시간 검증을 완료로 표시하지 않는다.

## 워크로드 인증

별도 kind 시험에서 등록한 네임스페이스·ServiceAccount·audience의 Kubernetes 토큰을 TokenReview로 검증하고 OpenBao 암복호화 전용 토큰을 발급했다. 다른 계정과 다른 audience는 거부했다. 역할 제거로 신규 발급을 즉시 닫고, 기존 OpenBao 토큰은 별도로 철회했다. ServiceAccount를 삭제한 뒤 Kubernetes TokenReview의 거부도 따로 확인했다. 첫 시도에서 계정 삭제 직후의 조회는 잠시 승인됐으므로, 운영 철회에는 역할 제거와 기존 토큰 회수를 함께 사용한다. 고객 RKE2에서의 자동 갱신·배치는 인수 범위로 남는다. [OpenBao Kubernetes 인증 API](https://openbao.org/docs/api/auth/kubernetes/) · [Kubernetes ServiceAccount 자격 무효화](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)

최종 상담 앱 이미지는 로컬 arm64에서 빌드했다. UID 10001로 실행되며 온프렘 암호화 모듈과 첨부 재확인 UI를 포함한다. 이미지 ID는 `sha256:cdf26af7932a89e06e3e2c6432615a4d76ca23383cea408822e2d1383ae67b2d`이다.
## 전용 저장소 연속 시험과 오류 원인 분리

12월 7일 독립된 arm64 Versity Gateway와 OpenBao에서 첨부 읽기·쓰기와 주기적 Transit 키 회전을 반복했다. 장시간 실행 중 쓰기 단계가 두 차례 일시 실패했고 이후 쓰기와 두 번째 키 회전은 다시 성공했다. 해당 실행이 시작할 때의 코드는 암호화 호출과 객체 저장 요청이 같은 오류로 처리되므로 두 실패의 세부 원인을 확정할 수 없다.

이후 코드에서 Transit의 기한·연결·권한 거부와 S3 쓰기 거부·연결 실패를 내부 고정 코드로 구분했다. 공개 HTTP 응답에는 기존 `object_store_unavailable`만 반환한다. 별도 90초 시험은 6회 모두 처리했고, 서명 CA가 신뢰하더라도 잘못된 서버 이름을 거부하는 경계, 키 조회 거부, 키 회전 및 회수 동작을 포함해 4개 시험이 통과했다. 장시간 실행의 실패를 대체하지 않는다. 원문과 시험 자원 정리는 `local-dev-records/sova-encrypted-soak-20261207/diagnostics-window`에 있다.

### 저장 응답 유실을 읽기로 확인

조건부 PUT이 저장 후 연결 종료나 읽기 시간 초과로 끝나면, 같은 첨부 ID를 한 번 읽어 체크섬·키 범위·복호화 결과를 검증한다. 이때 복호화한 평문이 현재 요청과 같으면 업무 메타데이터를 확정한다. 저장소의 500·502·503·504와 조건부 생성 충돌도 동일한 확인을 거친다. 실제 저장을 확인하지 못하면 503을 반환하고, 이미 다른 내용이 저장된 ID는 충돌로 처리한다. 쓰기 요청을 자동 재전송하지 않으며 명시적 권한 거부는 그대로 실패한다.

실제 Versity·OpenBao·TLS 및 PostgreSQL에서 SDK 응답 유실을 주입했다. 저장됐을 때는 PUT 한 번으로 HTTP 200과 같은 첨부를 확인했다. 저장 전 연결이 끊겼을 때는 503이었고 저장 개체와 읽기 가능한 업무 행이 모두 없었다. 다른 인증서 이름·권한 거부 및 키 회전·회수도 확인했다. 네 시험과 시험 자원 제거는 `local-dev-records/sova-consultation-encrypted-20261207/b`에 있다. 기존 장시간 실행에는 이 변경이 적용되지 않았다.

12월 12일 `7f0502f`에서는 앱의 같은 Transit 클라이언트가 새 연결을 열 때마다 명시된 신뢰 번들을 읽도록 했다. 로컬 TLS 서버의 CA를 바꾼 뒤 기존 번들로는 요청 본문이 서버에 전달되기 전에 연결이 거부됐다. 새 번들을 원자적으로 교체하자 같은 클라이언트에서 연결이 복구됐다. 번들이 사라지면 `transit_ca_unavailable`을 기록했다. TLS 전송과 객체 회귀 27개가 통과했다. 이 회전 시험은 TLS 전송 검사이며 실제 OpenBao 장기 시험은 별도로 기록한다.

### 네트워크 연결 없이 상담 앱 이미지 빌드

먼저 잠금 파일과 대상 아키텍처에 맞는 공개 패키지 wheel을 반입한다. 패키지를 담은 `wheelhouse/`의 상위 디렉터리를 아래 빌드 컨텍스트로 전달한다. 기반 이미지도 Dockerfile에 지정한 digest를 미리 반입한다. BuildKit은 런타임 단계에 wheel을 임시 마운트하고 잠금 파일의 SHA-256을 대조해 설치한다. 최종 이미지에는 해당 디렉터리가 들어가지 않는다. [Docker BuildKit의 이름 있는 빌드 컨텍스트](https://docs.docker.com/build/concepts/context/#named-contexts)

```sh
docker build --pull=false --network=none --platform linux/arm64 \
  --build-context consultation-wheels=/path/to/approved-input \
  --tag consultation:local examples/consultation
```

`6ddf820`로 해시가 고정된 36개 wheel을 사용해 오프라인 ARM64 이미지 빌드에 성공했다. 실제 컨테이너는 10001 UID로 실행됐으며 서비스 모듈의 해시가 일치했다. wheel 하나를 변형한 별도 빌드는 해시 불일치로 이미지 생성을 거부했다. 생성한 시험 이미지와 컨테이너는 제거했다. 이 시험에서 운영 DB나 외부 서비스에 접속하지 않았다. 원문은 `local-dev-records/sova-consultation-offline-build-dec12-Y3jRD3`, wheel 해시 목록의 SHA-256은 `a289f02f3bd807e9649cebdbd644578dbf4207cede8c6d833469be77ec3f62ed`다.

## 독립 VM에서 자격 갱신

[OpenBao Agent 배치 구성](../../examples/consultation/openbao-agent.hcl)은 HTTPS와 고정 CA로 연결하고, 등록된 클라이언트 인증서에 대해서만 앱 토큰을 발급받는다. Kubernetes에 종속되지 않는 VM 배치의 선택 경로다. 운영자가 앱용 인증서 인증 경로와 역할을 등록하고, 이름과 앱 전용 인증서 또는 전용 발급자를 확인한다. 인증서 개인 키는 Agent의 전용 읽기 마운트에만 둔다. [OpenBao 인증서 Auto-Auth](https://openbao.org/docs/2.6.x/agent-and-proxy/autoauth/methods/cert/) · [인증서 정책](https://openbao.org/docs/api/auth/cert/)

Agent와 앱의 격리된 볼륨에는 토큰 파일만 공유한다. Agent는 쓰기, 앱은 읽기 전용으로 마운트한다. 휘발성 볼륨과 같은 비루트 UID를 쓰며 파일 모드는 0600이다. 앱은 요청마다 새 파일을 읽으므로 재시작 없이 교체를 반영한다. 역할에는 해당 앱 키의 암복호화와 Agent 토큰 자체의 갱신만 준다. Agent의 API 프록시와 관리 리스너는 열지 않는다. [OpenBao File Sink](https://openbao.org/docs/agent-and-proxy/autoauth/sinks/file/)

긴급 회수 때는 새 발급을 막고 기존 토큰도 서버에서 회수한다. 이미 발급한 토큰을 막으려면 인증서 등록 교체와 별도로 회수가 필요하다. 전용 네이티브 OpenBao 시험에서 같은 이름의 미등록 인증서를 거부했다. 처음 발급한 토큰의 실제 갱신을 감사 로그로 확인했고, 운영자 회수 후 기존 토큰은 거부됐다. 새 인증서를 등록한 뒤 Agent가 받은 새 토큰으로 기존 암호문을 복호화했다. 앱이 사용하는 권한으로 키 메타데이터를 읽는 요청은 계속 거부됐다. 시험 서버와 Agent는 정리했다. 시험 CA는 전용 환경에서만 사용했다. 원문은 `local-dev-records/sova-openbao-native-agent-20261207-b`에 있다. 고객 PKI·HA 구성·운영 인증서 정기 교체의 인수는 별도다.


### Agent로 인증하는 실제 첨부 경로

ARM64 Versity의 전용 버킷과 실제 TLS OpenBao Agent를 같은 시험에 연결했다. 앱이 사용하던 초기 시험 토큰을 폐기하고 Agent 파일에서만 자격을 읽도록 한 뒤 35분 동안 첨부를 썼다. 이전 첨부와 신규 첨부를 함께 읽고, 키 회전 뒤 저장한 새 첨부의 암호문 버전도 확인했다. 인증서와 기존 토큰 회수 중에는 첨부 읽기가 거부됐다. 새 인증서로 받은 토큰을 통해 같은 첨부를 다시 읽었다.

인가 회수 후의 연속 관측 구간은 성공 171회, 응답 불가 0회, 토큰 교체 49회다. 전용 컨테이너와 볼륨은 제거했다. 제어된 회수 확인 중 발생한 예상 거부는 연속 관측과 별도다. 원문은 `local-dev-records/sova-encrypted-soak-20261207/agent-attachments-b`에 있다.


별도의 네이티브 Agent·Transit 시험은 80분 동안 매 회차 현재 토큰으로 기존 암호문과 새 암호문을 확인했다. 성공 398회, 응답 불가 0회, 자격 파일 교체 112회였고 pytest가 정상 종료했다. 이 실행의 연속 관측에는 S3가 포함되지 않는다. 원문은 `local-dev-records/sova-openbao-native-agent-20261207-long`에 있다.

### 읽기 실패의 구분

12월 8일 KST에 종료한 연속 시험 두 건에서 각각 2건의 응답 불가를 확인했다.

| 경로 | 관측 시간 | 성공 | 응답 불가 | 관측 최대 간격 |
| --- | ---: | ---: | --- | ---: |
| 기존 12초 Probe | 6시간 50분 | 1,999 | 기존 암호문 복호화 2건. 당시에는 세부 원인을 수집하지 않았다. | 19.85초 |
| 3초 Probe와 오류 분류 | 3시간 10분 | 3,680 | 첨부 왕복 중 Transit TLS 1건, S3 쓰기 연결 1건 | 4.57초 |

두 번째 시험은 자격 파일이 바뀐 시점 267회를 관측했다. 실패 두 건의 시작과 실패 확인 후에 읽은 자격 파일의 내용은 각각 같았다. 이 기록만으로 TLS·연결 실패 원인이나 첫 실행의 복호화 실패 원인을 확정할 수 없다. 시험은 두 건 모두 무오류 기준에 미달했다. 전용 S3 컨테이너와 볼륨은 모두 제거했다. 비공개 원문은 `local-dev-records/sova-encrypted-soak-20261207`의 `agent-attachment-endurance-20261207-night` 및 `replacement-timing-20261208-0YDsAO`에 있다. 두 상태 파일의 SHA-256은 각각 `14185ab44b2d731678143fd4f4f5543cd595c4fadfe849298df90b5d04ed3fb0`, `fed01ba8121ffb138ade82dcd3d2530daffc7e8cdc9933c3eab46051ac8e11f4`다.

12월 8일에는 자격 파일 부재·권한 오류, Transit의 인증서 오류와 서비스 거부, S3 읽기 권한 거부·개체 부재·전송·체크섬 검증을 내부 코드로 구분했다. 공개 앱 응답은 일반적인 첨부 오류를 반환한다. 장시간 결과에는 단계별 허용 목록의 코드와 횟수만 남긴다.

진단을 적용한 실제 Agent·OpenBao·Versity의 30분 시험은 145회 모두 성공했고 43회 토큰 교체가 관측됐다. 후속 90초 시험도 8회 모두 성공했다. 후속 시험에서는 다른 저장소 사용자의 읽기 거부, 없는 개체와 잘못된 TLS 이름, 자격 파일 부재·공개 권한을 각각 확인했다. 두 실행의 전용 S3 컨테이너와 볼륨은 제거했다. 원문은 각각 `local-dev-records/sova-encrypted-soak-20261207/diagnostic-attachment-20261207-ypvbPf`, `local-dev-records/sova-encrypted-soak-20261207/read-cause-20261208-ScIAhb`에 있다.

### 앱에서 Transit까지 상호 TLS

고객이 Transit 리스너에서 클라이언트 인증서를 강제하면 상담 앱도 전용 인증서와 최소 권한 토큰이 모두 있어야 연결한다. 운영자는 OpenBao 리스너에서 `tls_require_and_verify_client_cert`와 `tls_client_ca_file`을 설정한다. 앱에는 같은 파일에 인증서 체인과 해당 키를 넣고, 교체할 때는 완성된 파일을 원자적으로 바꾼다. 앱은 각 요청에서 새 TLS 자료를 읽는다. 두 디스크립터를 여는 사이 교체되면 로컬 파일 확인을 한 번 다시 한다. 계속 교체 중이거나 파일 권한이 넓거나 심볼릭 링크면 전송을 보류한다. 앱의 발급자·SAN 검증, 리스너의 클라이언트 인증서 검증, 토큰의 경로 권한을 독립 적용한다. [OpenBao TLS 리스너](https://openbao.org/docs/configuration/listener/tcp/)

12월 12일 실제 로컬 OpenBao에서 같은 토큰으로도 인증서가 없으면 연결이 거부됨을 확인했다. 유효한 인증서로 암호화·복호화한 뒤 다른 CA의 인증서로 바꾸자 TLS 단계에서 거부됐다. 새 정상 인증서로 교체한 다음 기존 암호문을 복호화했고 앱 인스턴스는 유지했다. 파일 권한·심볼릭 링크 거부 및 같은 인증서에서 토큰 회수 후 권한 거부, 새 토큰 복구도 확인했다. Mac에서 동일 파일의 디스크립터를 한 번만 연 최초 시험은 SSL이 인증서와 키를 따로 읽는 과정의 파일 위치 공유로 실패했다. 같은 inode를 독립적으로 연 파일 두 개로 재시험해 15개가 통과했다. 원문은 `local-dev-records/sova-transit-mtls-dec12-{5g5wvF,YzNn3Q}`에 있다. 장기 운영 중 TLS 연결 오류와 고객 인증기관·인증서 폐기는 별도 확인 범위다.

후속 시험에서 파일 확인 도중 한 번 교체하면 새 자료로 복호화했다. OpenBao 감사 로그에는 복호화 요청 한 건만 남았다. 두 차례 모두 교체가 겹치면 복호화 요청을 보내지 않았다. 실제 OpenBao와 파일 경계 시험 8개가 통과했다. 원문은 `local-dev-records/sova-credential-open-retry-dec12-TUQISm`에 있다.

### 키 서비스 리더 장애와 정족수

별도 저장 경로를 사용하는 OpenBao 2.7.3 프로세스 세 개를 TLS로 연결했다. 원본 리더 프로세스를 강제 종료한 뒤에도 남은 두 노드가 리더를 선출했다. 앱은 같은 주소와 같은 자격으로 8.207초 뒤 기존 암호문을 다시 읽었다. 복구 전 읽기에서 응답 불가가 50회 관측됐다.

기본 설정에서는 정족수를 잃은 대기 노드가 저장을 바꾸지 않는 복호화를 처리했다. 현재 권한을 다시 확인할 수 없을 때도 읽기가 계속되면 안 되는 인수 프로필에는 `disable_standby_reads = true`를 사용했다. 그 구성으로 노드 한 개만 남긴 뒤 복호화 세 건이 모두 거부됐다. 같은 디스크를 가진 노드를 다시 시작해 정족수를 복구하고 키를 회전하자 새 암호문은 v2로 생성됐고 기존 v1은 그대로 읽혔다. 앱 자격에는 키 설정 조회 권한이 없었다. [OpenBao의 대기 노드 읽기 설정](https://openbao.org/docs/concepts/ha/#horizontal-scalability)

검증은 같은 호스트의 별도 프로세스·데이터 경로에서 수행했다. 상태 비저장 진입점 교체, 고객의 물리 장애 영역·키 복구 절차·S3 전체 가용성은 별도 검증 항목이다. 시험 프로세스 세 개를 모두 종료했고 최종 보고서 SHA-256은 `9674537c297b58f3b908a797c8fe80197ff1b19798c4493d3217bf8ca3869637`이다. 기본 구성의 관측과 엄격한 구성의 원문은 각각 `local-dev-records/sova-openbao-raft-ha-20261208-Ti6ZVy`, `local-dev-records/sova-openbao-raft-ha-20261208-mAjA44`에 있다.

### 첨부 작업이 밀릴 때의 상담 앱 보호

`cfb1a76`에서 상담 앱 프로세스 하나가 읽기와 쓰기를 합쳐 첨부 작업을 네 건까지 받는다. 자리가 없으면 새 작업은 HTTP 503과 `Retry-After: 2`를 반환한다. 업로드는 본문을 읽기 전에 자리를 확보한다. 연결을 끊은 호출의 자리는 백엔드 처리와 메타데이터 기록이 끝날 때 반환한다. 이 제한은 이미 접수된 작업이나 기존 쓰기 게이트의 효력을 바꾸지 않는다.

전용 TLS PostgreSQL과 상담 API 시험에서 첨부 읽기 네 건을 지연시킨 동안 새 첨부에 503, 다른 사용자의 채팅 쓰기에 200, 다른 방의 첨부 요청에 403을 확인했다. 지연이 풀린 후 같은 첨부 요청이 성공했다. 단위 시험에서는 호출 취소 후 백엔드 처리가 끝날 때까지 자리가 반환되지 않았다. 단위 37개와 실제 PostgreSQL 연동 20개가 통과했다. 이 시험의 지연은 지정한 첨부 백엔드에서 통제했으며 분산 스토리지의 지연 상한과 운영 동시 처리율은 별도다.

검증 원문은 `local-dev-records/sova-attachment-capacity-dec12-LoSL8J/committed`에 있다. 실행 보고서 SHA-256은 `a30125b10e9c9c84fcccfbd48ed0182b91c798f3c72e2e8f98de5d5064714d30`다.

### 신뢰 갱신 코드를 포함한 양방향 재시험

`ffe5bd6`에서 독립 TLS PostgreSQL 두 대, 실제 Versity·OpenBao 인증서 경로를 사용했다. 순방향에서 두 첨부를 대조했고, 하나는 쓰기를 받는 동안 사전 복사했다. 차단 직전의 업로드도 포함됐다. 출발 객체 저장소를 사용할 수 없는 상태에서 목적지로 첨부를 읽었다. 목적지에서 만든 새 첨부를 포함해 세 개가 원본 복귀 뒤 남았다. 실제 스토리지와 DB를 사용하고, 업무 요청은 프로세스 내부 시험 클라이언트에서 보냈다. 복귀 제어는 시험 소유자의 SQL을 사용했다. 동일 경로의 운영 승인과 클라우드 장애 시험은 별도다.

### 완료된 첨부 업로드의 재요청

`d1bf7bc`부터 같은 요청을 재전송하면 앱은 쓰기 게이트를 확인하고 동일한 상담방·작성자·본문 지문·파일명으로 완료된 DB 기록을 조회한다. 모두 일치하면 기존 업로드 응답을 돌려준다. 새 업로드와 준비 상태에는 조건부 저장 및 기존 확인 읽기 절차를 적용한다. 같은 ID의 다른 내용이나 파일명은 충돌로 처리한다. 다운로드 시에는 저장소와 암복호화 서비스의 응답 및 내용 무결성을 검증한다.

전용 TLS PostgreSQL·OpenBao·Versity에서 실제 키 서비스 자격을 철회한 뒤 완료 요청 재전송은 HTTP 200, 새 업로드와 이전 첨부 내려받기는 HTTP 503이었다. 재전송 전후 기존 암호문 바이트가 일치했고, 내용·파일명 변경은 409, 다른 상담방 요청은 403이었다. 쓰기 중지 중에는 완료된 요청의 재전송도 거부됐다. 상담 앱 회귀 20개와 암호화·자격 교체 시험 3개가 통과했다. 전용 DB와 S3 컨테이너·볼륨을 제거했다. 원문은 `local-dev-records/sova-attachment-replay-dec12-1bN3EP`이며 상담 회귀와 실제 저장소 실행 보고서의 SHA-256은 각각 `0a99fb9892cffbecd822e1639db4367e7760d5e3c6548614fbc1e07c18b7b3d5`, `9b887f7506caca0495a05177b4b3b8df0328c639165c16a89b9b208ac6fff710`이다.

### 첨부 이전 기한과 사전 복사 결과의 만료

`fbf0822`는 출발지 읽기, 목적지 쓰기, 목적지 확인 읽기를 각각 시작하기 전에 이전 기한을 확인한다. 사전 복사 기록을 쓰는 경우 그 기록의 만료와 실행 기한 중 빠른 시각을 적용한다. 이미 시작한 저장소 요청이 끝난 뒤 기한이 지났으면 다음 요청과 완료 판정을 보류한다. 저장된 파일은 남을 수 있어 후속 실행에서 같은 키·본문을 다시 확인한다. 기존 업무 쓰기 차단은 유지된다.

실제 TLS PostgreSQL과 로컬 첨부 파일을 사용했다. 출발지 읽기가 기한에 끝난 경우 목적지 쓰기 0회, 목적지 쓰기가 기한에 끝난 경우 확인 읽기 0회, 사전 복사 확인 도중 만료된 경우 이전 영수증 미발급을 확인했다. 업무 쓰기 차단을 유지한 상태에서 새 실행은 파일을 정확히 대조했다. 암호화 저장소와 독립 TLS PostgreSQL 두 대의 별도 왕복 시험에서 이전 첨부 2개와 복귀 첨부 3개를 확인했다. 사전 복사 1개와 쓰기 차단 직전의 신규 첨부도 포함됐다. 시험 23개와 왕복 3개, DB 시계, 전용 DB·S3 자원 제거가 통과했다. 원문은 `local-dev-records/sova-attachment-relay-dec12-7HhI45/{deadline,deadline-return/native}`에 있고 각 실행 보고서 SHA-256은 `931c5fac7b61678cae1ad8d4d9ded07b97ae4770d25453bbabf37ed1d3443d26`, `43fd07be9cba92b1fc405340c04c0ec5890e17a27c623a29a819a81c47e84eec`다.

### 로컬 시험 중계의 TLS 대기와 장애 관측

`50132f6`의 시험 중계는 접속을 받는 루프와 TLS 협상을 분리한다. 각 연결의 작업 스레드에서 TLS 협상을 수행하고 답이 없는 소켓에는 5초 상한을 적용한다. 검증기는 첫 정상 TLS 연결의 서버 콜백을 통제된 상태에서 잠시 대기시켰고, 그동안 두 번째 정상 연결의 HTTP 200을 확인했다. 이후 첫 연결도 HTTP 200으로 완료했다. 원문 `local-dev-records/sova-attachment-relay-dec12-7HhI45/tls-concurrency.xml`의 SHA-256은 `308594f37f36cde808ae6dd70663984ef80b9e46483053546ac069a6b9dd7a08`이다. [Python TLS 문서](https://docs.python.org/3.12/library/ssl.html#ssl.SSLContext.wrap_socket)

지속 시험은 첨부 쓰기, 기존 파일 읽기, 새 파일 읽기와 암호문 검사를 각각 기록한다. 쓰기 결과를 확인할 수 없었던 경우에만 확인 읽기의 원인 코드도 보존한다. 이 계측으로 직전 45분 시험에서 확인한 18건의 원인을 소급해 판단하지 않는다.

`50132f6`의 45분 시험에서 회차 사이에 1초를 기다렸다. 2,415회 성공, 응답 불가 1회, Agent 토큰 변경 63회이며 가장 긴 표본 간격은 2.122초였다. 실패 시점은 39분 19.122초였고, 기존 첨부를 S3에서 읽는 중 `s3_read_tls`가 기록됐다. 해당 회차의 토큰 파일은 바뀌지 않았다. 쓰기 결과 미확정은 0건이었다. 시험은 무오류 기준에 미달했고 전용 저장소 컨테이너와 볼륨은 정리했다. 원문은 `local-dev-records/sova-attachment-relay-dec12-7HhI45/dense`이며 상태·JUnit SHA-256은 각각 `013cd7690121e3abaf2afee04e145608c84beacdbe5bc84f7b5b115f1d2a1088`, `6ad8b3ce567bf927c117e5e30caa6f7526c976aeebdb3b1101b92b3d431c387b`다.

`165cdd5`부터 S3 TLS 오류에 인증서 검증 실패와 TLS 연결 종료를 각 코드로 남긴다. 최초 회귀에서는 SDK가 별도 유형으로 감싼 호스트명 불일치를 구분하지 못했다. 해당 유형을 추가한 뒤 실제 로컬 저장소에서 주소와 인증서가 맞지 않는 읽기를 구분했고, TLS PostgreSQL·OpenBao·Versity 시험 5개와 SDK 단위 시험 42개가 통과했다. 앱의 첨부 오류는 HTTP 503으로 전달된다. 앞선 45분 시험의 TLS 오류는 상세 원인 미확인으로 보존한다. 원문은 `local-dev-records/sova-attachment-relay-dec12-7HhI45/tls-verified`이며 실행 보고서 SHA-256은 `04d3be7cb7e5b4cc6b71712137f51ef66467e6650a0a4a7cfd2f41cb5fee73fa`다.

관련 시험 3개가 통과했고 DB·Versity 컨테이너·볼륨을 정리했다. 원문은 `local-dev-records/sova-encrypted-current-recheck-dec12-oNOwRC/qualification`에 있다. 양방향 보고서의 SHA-256은 `e3199dea44d704127ffc5761420e825f687d74ead3cb06845d36f422baf46e18`이다.

### 12월 13일 저장소 직접 TLS와 첨부 왕복

시험기에 직접 TLS 경로를 추가했다. 전용 Versity에 서버 인증서를 설정하고 루프백 HTTPS 주소와 별도 CA 파일을 등록한다. 애플리케이션과 독립 검사기가 이 CA로 저장소를 검증하며 OpenBao의 클라이언트 인증 경로는 그대로 사용한다. 응답을 의도적으로 바꾸는 시험은 로컬 중계 경로에서 수행한다. 최초 직접 경로 실행에서는 중계의 409 주입을 기대하는 시험 한 건이 실패했다. 그 시험을 경로별로 분리한 뒤 다시 실행했다.

`ffdbda9`의 직접 TLS에서 스토리지 자격 교체, 기존 자격과 별도 CA 거부, 실제 PostgreSQL을 사용한 상담 앱 시험 4개가 통과했다. 별도의 독립 TLS PostgreSQL 두 대에서 순방향·원본 복귀 시험 3개가 통과했다. 이전 첨부 2개와 복귀 첨부 3개를 대조했고, 목적지에서 원본 저장소를 사용할 수 없는 동안에도 첨부를 내려받았다. 테스트 HTTP 클라이언트와 승인용 시험 SQL을 사용했다. 실행 전후 저장소 CA·소스 해시, DB 시계·파일 제거, Versity 컨테이너와 두 볼륨 정리를 확인했다.

원문은 `local-dev-records/sova-native-store-final-dec13-hWFkLi/native`에 있다. 자격 교체와 왕복 실행 보고서의 SHA-256은 각각 `abc62c04fdd1a2026a9244fbe69f3620a12d5f08415e0aae55e616e126a75426`, `81bd31369853d621ba6a7ca4dbd44a7a69cf7d84870550689d38ac7799191655`다. [Versity Gateway TLS 설정](https://github.com/versity/versitygw/wiki/Docker)

#### 45분 직접 TLS와 중계 비교

| 고정 코드와 경로 | 성공 회차 | 응답 불가 | Agent 토큰 변경 | 최대 표본 간격 | 판정 |
| --- | ---: | ---: | ---: | ---: | --- |
| `c811632`의 시험 TLS 중계 | 2,367 | 1 | 63 | 2.739초 | 미통과 |
| `b517f83`의 Versity 직접 TLS | 2,336 | 0 | 62 | 4.348초 | 로컬 지속 기준 통과 |
| `dd289c5`의 시험 TLS 중계와 SDK 계측 | 2,439 | 0 | 62 | 1.877초 | 로컬 지속 기준 통과 |

중계 시험에서는 24분 31.440초에 새 첨부의 S3 읽기가 `s3_read_tls`로 실패했다. 해당 회차 중 토큰 파일 교체는 관측되지 않았다. 쓰기 결과 미확정은 0건이고 별도 권한·호스트명 거부 시험 1개는 통과했다. 직접 TLS 시험에서는 앱의 Transit 클라이언트 인증서를 38회 교체했고 마지막 Transit 키 버전은 156이었다. 두 실행 모두 실행 전후 파일 해시와 저장소 컨테이너·볼륨 제거를 확인했다. 인증서 구성과 전송 계층이 다른 두 실행을 같은 호스트에서 일부 병렬로 진행했다. 표본 수 차이를 성능 차이로 해석하려면 반복 시험이 필요하다.

중계 원문은 `local-dev-records/sova-attachment-reason-dec13-rKIyO5/dense`, 직접 TLS 원문은 `local-dev-records/sova-direct-attachment-dec13-21q3bw/direct`에 있다. 상태 파일의 SHA-256은 각각 `335b59d5facb448c5ce8a5b3e4bd6ba618065740d2e872d5625f75f18d6c7008`, `a63c7e9f966619e2bb5ab623676e9cc843cb59f268391373268266d5fbeb578b`다.

`dd289c5`의 지속 시험기는 SDK가 통보한 TLS 오류에서 예외 유형·횟수·OpenSSL의 제한된 오류 코드만 보관한다. 두 경로의 다른 서버 이름 또는 다른 CA 시험에서, 검증 거부를 SDK 시도 1회로 기록했다. 접속 주소·요청 데이터·자격증명과 예외 메시지는 보고서에 넣지 않는다. `414ccbf`의 기존 중계 회귀 5개도 별도 TLS PostgreSQL에서 통과했다. [Boto3 이벤트 계약](https://docs.aws.amazon.com/boto3/latest/guide/events.html#needs-retry)

SDK 계측을 포함한 중계 실행 중 앱의 Transit 인증서를 40회 교체했고 마지막 키 버전은 163이었다. 지속 시험과 실제 스토리지 자격·인증서 거부 시험이 모두 통과했다. 앞서 관측한 TLS 오류는 재현되지 않아 원인은 미확정이다. 원문은 `local-dev-records/sova-attachment-observer-dec13-M3jdvC/dense`에 있다. 상태 파일과 JUnit SHA-256은 각각 `99ac45a8a5e290c2e04c1b71bc40afebf276ec6aabab608e23a08a536b9446f4`, `0b990531ab31db803aad97f96a0bb49cf5f7736a1f2937a2f8e43348c82570d7`이다. 고정 소스와 OpenBao 실행 파일의 해시, 시험 컨테이너와 볼륨 제거를 확인했다.

### 12월 13일 이전 원장의 버전 보존과 사설 CA

Object Lock은 `Enabled`라고 응답하지만 버전 보관 경로가 빠진 Versity에서는 버전 관리 상태와 쓰기 버전이 모두 없었다. `c63d1af`부터 실제 원장 항목을 추가하기 전에 Object Lock과 버전 보존을 함께 조회한다. 이 환경에서 원장을 추가하려는 호출을 거부하고 독립 조회로 기록이 0건임을 확인했다. 버전 보관 경로가 있는 전용 저장소에서는 기록 1건을 추가한 뒤 버전이 지정된 내용과 잠금을 다시 읽었다. [버킷 버전 관리 API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html) · [Object Lock 구성 API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectLockConfiguration.html)

`414ccbf`에서 서비스 설정의 `ca_file`을 사용해 사설 HTTPS witness를 연결할 수 있다. 실제 Versity에서 다른 CA로는 연결을 거부하고, 등록한 CA로는 원장 기록을 추가·재조회했다. 원문은 `local-dev-records/sova-object-version-final-dec13-noIZzt`와 `local-dev-records/sova-witness-config-tls-dec13-VmVGZ8/versioned-verified`에 있다. 버전 보존이 빠진 버킷의 관측 SHA-256은 `7abff6d29b013572a65c5837b5bd8277ac0e384babc519cc0fe238e44833074e`, 서비스 설정의 CA 검증은 `ea5fb652041d42db59b124315fe754d8552d5e6c2ed440029f8075512fbeca42`다. [운영 마운트와 권한](../../deploy/kubernetes/README.md)

같은 `414ccbf`에서 버전 보존을 켠 Versity와 독립 TLS PostgreSQL로 원장 시험 17개를 통과했다. 원장 내용·잠금 대조, 경합, 보존 중 삭제·기간 축소 거부와 DB 복원 뒤 원장 비교가 포함된다. DB와 전용 컨테이너·볼륨을 제거했다. 실행 보고서는 `local-dev-records/sova-witness-config-tls-dec13-VmVGZ8/authority/authority/run.json`에 있으며 SHA-256은 `0c0f31b1e0d66adccf4c9e0c5e7235dbc9538bdcc222b9cf5d19d6fde3825880`이다.
