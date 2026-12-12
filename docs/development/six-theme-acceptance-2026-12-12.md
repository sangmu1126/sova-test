# Sova 여섯 테마 실측과 남은 운영 인수

개인 `sova-test`의 `feature/onprem-runtime-adapters`에서 [통합 명세 v1.1](../specifications/contract-driven-migration-platform-v1.1-integrated-notion.md)을 기준으로 검증했다. 실측은 이 Mac의 전용 시험 환경에서 진행했다. 기존 개인 AWS·GCP 현장 기록은 연결 경로의 이력으로 사용했다. 이번 작업에서 새 유료 클라우드 자원과 운영 자격을 발급하지 않았다.

| 테마 | 확인한 범위 | 운영 인수 조건 |
| --- | --- | --- |
| 무중단 이전 | 독립 TLS PostgreSQL 세 곳에서 125ms 간격 주문 720건을 첫 요청으로 접수·확정했다. 두 실행 모두 첫 전송 시간, 쓰기 정지 5초, 완료 15초 기준을 충족했고 목적지 금액·영수증이 일치했다. 앞선 반복의 전송 지연과 일시 조회 실패도 실행별로 보존했다. [주문 근거와 개별 실행](../design/durable-order-intake.md) | 고객이 사용할 Edge·앱·DB로 계약 부하 중 이전과 원복을 반복한다. DB 건수·금액 일치와 요청·지연 예산을 각각 판정한다. |
| 보안·거버넌스 | 실제 TLS PostgreSQL에서 역할·테넌트 범위와 보류를 확인했다. 전용 Kubernetes에서는 API 한 개와 API·작업자 두 개의 지정 격리 및 복귀를 확인했다. 별도 실환경 조합에서 플랫폼 자격 회수 후 고객 역할의 배포·신규 저장·복원·인증이 유지됐다. 정상 이전 브라우저에서 두 신원의 로그인, 자기 승인 403, 워크로드 지도를 확인했다. [거버넌스 설계](../design/security-governance.md) · [사용자 경로](user-journey-six-themes-2026-11-19.md) | 같은 운영 계획으로 IAM·네트워크·감사·복구의 권한 거부와 재확인을 수행한다. 검색·기록·로그의 보존과 승인 결속을 확인한다. |
| 목적지 기능 재현 | Kubernetes 없이 독립 Linux에서 두 DB와 HAProxy를 사용했다. 상담 앱 OCI의 실제 로그인, 테넌트·익명 접근 거부, 앱 재시작 후 메시지와 감사 기록 보존을 검증했다. 별도 OpenBao·Versity 시험에서 첨부 이전과 원복을 확인했다. Azure VM·AKS·Key Vault·Blob은 공급자 응답 계약 시험을 사용했다. [런타임 경로](../design/onprem-runtime-adapters.md) · [첨부·키 관리](onprem-encrypted-attachments-2026-12-05.md) · [목적지 보호](../design/destination-parity.md) | 목적지별 운영 IAM·시크릿·관측·첨부·복원 계약을 실제 자원으로 검증한다. 원본 클라우드 접근을 끊은 상태에서 고객 업무를 확인한다. |
| AI 리소스·데이터 위치 | 사설 `llama.cpp`의 실제 호출에 요청 예산·중복 제한과 실행 위치 정책을 적용했다. 별도 Mac 다국어 분류는 54건 중 47건 일치였다. 격리된 vLLM은 모델 파일을 읽었으나 가장 긴 1,750초 준비 한도에서도 추론 API를 열지 못했다. [공급자별 검증 범위](../design/ai-residency.md) | 지정 모델의 실제 처리 위치·저장·로그·도구 실행 경계를 확인하고, 고객 품질과 가용성 기준을 충족한다. |
| AI 에이전트·샌드박스 | 제한된 Harbor 작업과 독립 검증의 서명 근거를 승인 후보와 연결했다. 전용 kind에서 배포·원복의 실제 이미지 digest와 HTTP 응답을 확인했다. 실제 Trivy 결과가 확정 불가일 때 후보를 보류하는 경로도 관측했다. [격리·검증 설계](../design/sandbox.md) · [스캐너와 원복](scanner-backed-remediation-2026-12-08.md) | 같은 고객 변경에서 격리·정책·서명·승인·배포·롤백을 함께 확인한다. |
| 비용·횡단 관측 | 실제 Collector → mTLS → Prometheus와 PostgreSQL에서 재시작 뒤 관측 기록, 회수된 자격·다른 환경의 수집 거부, OTLP의 정확한 시간 경계를 검증했다. 실제 브라우저에 표시한 AWS·GCP 금액은 합성 FOCUS 데이터다. Azure는 공개 단가를 확인했다. [관측·비용 설계와 기록](../design/observability-cost.md) | 현행 청구 원본, 실제 목적지 운영비와 보존 기간을 같은 이전 계획·기간에 결속한다. |

### 125ms 주문 이전과 보관 단가 재검증

`86ec257`을 고정한 독립 TLS PostgreSQL 세 대에서, 연결 준비 여부가 다른 두 번의 시험을 각각 통과했다. 125ms 간격으로 720건을 최초 시도에 접수·확정했고, 첫 전송 시간, 쓰기 정지 5초, 최대 완료 15초 기준을 모두 충족했다. 두 시험에서 상태 조회 실패는 0건이며 목적지 금액·영수증도 일치했다. 앞서 `b49ae32`에서 한 번은 719건만 첫 전송 기준을 충족했다. 같은 Mac에서 시험한 결과이며 외부 Edge와 운영 자격은 포함하지 않는다. [실행별 시각과 증거](../design/durable-order-intake.md#https-연결-준비-여부를-구분한-125ms-시험)

`80ff324`부터 보관한 AWS·Azure 단가의 최초 수집 시각을 원본과 함께 등록한다. 이전 Azure 공개 응답을 원래 수집 시각으로 다시 처리했을 때 원문 해시·수집 시각·시간당 단가가 기존 결과와 모두 일치했다. 경과한 응답이 파일 복사 후에도 콘솔 읽기 모델에서 과거 기록으로 유지되는 시험과 함께 비용·운영 조회 103개를 통과했다. 공급자 청구 조회·요금 자원 생성은 없었다. [단가 등록 절차](../design/observability-cost.md#azure의-공개-컴퓨팅-단가)

`481670f`에서는 공급자별로 24시간 유효기간을 적용한다. 실제 인증·브라우저 환경에서 합성 AWS와 Azure 단가를 한 화면에 서로 다른 수집 상태로 표시했다. 저장해 둔 실제 Azure 공개 응답의 재처리도 원래 단가·시각·지문과 일치했다. 현재 운영 청구가 들어오는 경로에서는 별도 인수가 필요하다. [공급자별 수집 시각 근거](../design/observability-cost.md#공급자별-공개-단가-수집-시각)

## 동일한 콘솔 소스의 정상 이전과 원본 복귀

`c1111ee`의 콘솔을 새로 빌드하고 등록된 Chromium, 전용 Keycloak과 TLS PostgreSQL로 정상 이전 시험 1건을 통과했다. 브라우저에서 두 계정의 PKCE 로그인, 자기 승인 HTTP 403, 앱 워크로드 지도, 원본 폐기 보류가 표시됐다. 모바일 가로 넘침, 페이지 오류, 로그아웃 뒤 남은 토큰은 관측하지 못했다. 업무 주문 3건을 모두 확인했고 쓰기 차단 구간의 HTTP 오류 1건은 보고서에 남겼다. 운영 무중단 자격을 발급하지 않았다.

소스 체크아웃과 실행 파일의 대조, 콘솔 빌드 지문, DB 시계 검사, DB·IdP·시험 네트워크 제거를 확인했다. 원문은 `local-dev-records/sova-console-full-provenance-dec12-drPXet/qualification`에 있다. 실행 보고서 SHA-256은 `85e132248664365a6b3e1a64999046b4fd7a3b4fe0bab8a7616c48700201c47d`, 브라우저 업무 보고서는 `2b7e878d4a223a5aa6f63b9a2f3ab0ed86b507ce2e552f9f49db73b99ab4237f`다.

같은 콘솔 소스에서 별도 승인 원본 복귀도 통과했다. 서로 다른 두 신원의 PKCE 로그인·자기 승인 거부를 확인했다. 이전 과정의 신규 주문을 포함한 논리 주문 4건이 모두 확정됐고, 요청 5회 중 쓰기 차단 구간의 HTTP 오류는 1건이었다. 콘솔과 실제 DB를 확인하고 두 작업자, 시험 DB와 인증 서버를 정리했다. 같은 묶음의 실행 결과 불명 시 보류는 인증 서버 준비 시간 600초를 넘어 브라우저 업무 흐름을 시작하지 못했다. 원문은 `local-dev-records/sova-console-exact-negative-dec12-RzzBia`, 복귀 보고서 SHA-256은 `3713d40dc116a7dac07cbdb399647b730592c391479c2d305f18abdca57c17eb`, 준비 실패 보고서는 `b211c866cbb98c8db4c484265136defcad83a0c6129b2d1cd54c2bd8d1885db9`다. 작업자 종료 보류의 이전 통과 기록은 고정한 별도 소스로 남아 있다. [사용자 경로 기록](user-journey-six-themes-2026-11-19.md)

### 현행 코드의 브라우저 사용자 흐름

`86ec257`로 콘솔을 빌드하고 실제 Chromium·Keycloak·TLS PostgreSQL에서 실행기 종료 흐름을 통과했다. DB 복사 직후 실행기를 강제 종료하고 같은 계획에 보안 보류를 기록했다. 다음 실행기는 복사를 반복하거나 목적지 쓰기를 열지 않았다. 화면에서 `SOURCE_FENCED`, 미확정 효과, 원장 보류 한 건과 영향을 받은 워크로드를 확인했다. 독립 SQL 대조에서 기존 주문 한 건은 일치했고 차단 요청 두 건은 HTTP 503으로 기록됐다. 화면의 AWS·온프레미스 환경 이름과 의존성 인벤토리는 시험용 등록 값이다.

두 신원의 PKCE 로그인, 자기 승인 HTTP 403, 브라우저 오류 0건을 확인했다. Keycloak 준비에 47.89초가 걸렸다. 소스와 콘솔 빌드 지문, DB 시계, 시험 DB·인증 컨테이너·네트워크 제거를 확인했다. 원문은 `local-dev-records/sova-intake-resume-dec12-Qd6EWD/browser-unknown`에 있다. 업무 보고서 SHA-256은 `2dc24a3b2affedddec4bd9801bd1b09a67f9e2e9d0a6b4aa41be00ff19f7cc53`, 실행 보고서 SHA-256은 `e4fa38cb3bdcc61cdcebdf06f517eebbdd73f47ef310dcb87e3f6f9d40edc312`다.

같은 `86ec257` 콘솔 빌드의 정상 이전도 통과했다. 브라우저에서 두 계정의 승인 분리와 워크로드 지도를 확인했다. 쓰기 차단 중 HTTP 503 한 건을 기록하고 전환 후 진행한 주문을 포함해 세 건을 확정했다. 목적지 DB 대조와 전용 DB·인증 서버 제거가 통과했다. 원문은 `local-dev-records/sova-intake-resume-dec12-Qd6EWD/browser-complete`에 있다. 업무 보고서 SHA-256은 `55852cc38b0554a7aa0dedcacda11e1b7b8e09f1fe4dd7bdf8a600105c455e0d`다.

별도 승인을 거치는 원본 복귀도 같은 콘솔 빌드에서 통과했다. 처음 목적지에서 접수한 주문을 포함해 네 건을 원본에서 확인했다. HTTP 요청 다섯 회 중 쓰기 차단 구간 응답은 503 한 건이었다. 출발과 복귀 실행기가 모두 정상 종료했고 DB 시계와 전용 DB·인증 서버·네트워크 정리가 통과했다. 원문은 `local-dev-records/sova-intake-resume-dec12-Qd6EWD/browser-failback`에 있다. 업무 보고서 SHA-256은 `728ae2e62852748001bed8a9b53213ca89fc8a265398195cdd014ca9a391c4e0`다.

## 첨부파일 연속 시험과 종료 검사

| 코드와 시험 | 시간 | 성공 | 응답 불가 | 최대 표본 간격 | 판정 |
| --- | ---: | ---: | ---: | ---: | --- |
| `17dbd56` OpenBao Agent·Versity | 6시간 10분 | 6,334 | 2 | 7.861초 | 미통과 |
| `eca310e` OpenBao Agent·Versity, 앱의 mTLS | 3시간 | 3,031 | 0 | 8.252초 | 업무 관측 통과, 종료 검사 실패 |
| `bed6a5e` OpenBao Agent·Versity, 1초 간격의 앱 mTLS | 45분 | 1,602 | 19 | 11.883초 | 미통과 |
| `50132f6` OpenBao Agent·Versity, TLS 중계 작업 분리 | 45분 | 2,415 | 1 | 2.122초 | 미통과 |

6시간 10분 시험의 응답 불가는 S3 읽기 전송 오류와 Transit TLS 오류 각 1건이었다. 두 표본에서 같은 회차 중 토큰 파일 변경은 관측되지 않았다. 이 결과만으로 원인을 확정할 수 없다. 3시간 시험에서 확인한 토큰 값 변경은 254회, 재시작 없이 교체한 앱 클라이언트 인증서는 50회다. 두 시험 모두 시험용 버킷의 종료 검사가 객체 목록의 첫 페이지에서 멈춰 `BucketNotEmpty`를 반환했다. 바깥 실행기는 각 전용 저장소 컨테이너와 두 시험 볼륨을 정리했다. 두 pytest의 종료 코드는 실패다.

파일 원문은 `local-dev-records/sova-encrypted-soak-20261207/strict-attachment-dec12-vvuyO6`과 `local-dev-records/sova-s3-dense-dec12-WLKGcI/qualification`에 있다. 관측 상태 SHA-256은 각각 `72694df804b89fb95dd2883bcbe71c2256b5755cc392467e469a033145a59378`와 `19ac2ab3e3daa9214892350b52e83742e54e8b7b6b11a88379472ec60bf24d92`다. S3 객체 목록의 응답은 페이지당 최대 1,000개다. [S3 ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html)

`bed6a5e`에서 전용 시험 버킷의 모든 목록 페이지를 읽은 뒤 정리하도록 수정했다. 실제 Versity에서 객체 1,001개를 만들고 첫 응답이 잘렸음을 확인한 뒤, 삭제된 버킷에 대한 HEAD의 HTTP 404까지 확인했다. 같은 묶음에서 실제 OpenBao Agent·Versity의 mTLS 첨부 경로 75초 동안 21회 성공·응답 불가 0건, 잘못된 저장 신원·서버 인증서 거부를 포함해 3개 시험이 통과했다. 시험 컨테이너와 볼륨은 모두 제거했다. 기존 두 장시간 실행의 판정은 그대로 기록한다. 원문은 `local-dev-records/sova-agent-cleanup-dec12-f39hSv/qualification`이며 JUnit SHA-256은 `9b615b5cfe6facd8626b2485819cc36e99430000c331e7968ff50749a013dcdf`다.

45분 시험은 표본 간격을 1초로 좁혔다. 약 39분 이후 S3 읽기 타임아웃 1건과 쓰기 결과 미확정 18건이 관측됐다. 해당 시험이 사용한 버전에서는 미확정 쓰기의 확인 읽기 원인을 구분할 수 없다. 회전된 자격 관측은 63회였다. 버킷 정리 오류는 발생하지 않았고 시험 컨테이너와 볼륨도 제거했다. 원문은 `local-dev-records/sova-agent-dense-rerun-dec12-cbVDqt/qualification`, 상태 SHA-256은 `976486e3792d448d54ebce838db6c558299d9ad85e1aeb2f08def1707ecd4d5e`다.

`a0e8aad`에서 쓰기 결과를 확인할 때 실패 원인을 안전한 코드로 남긴다. 전용 OpenBao·Versity에 같은 첨부를 다시 제출하고, 이어진 확인 읽기 하나에 HTTP 503을 반환하는 통제 시험을 실행했다. 미확정 쓰기와 `s3_read_unavailable` 원인을 함께 확인했다. 응답 복구 후 기존 암호문 바이트와 복호화 결과가 동일했다. 연결 시간 초과의 단위 시험도 정상 처리에 쓰기 재전송이 추가되지 않았음을 확인했다. 45분 시험의 18건은 실제 원인이 확인되지 않은 상태로 유지한다. 원문은 `local-dev-records/sova-attachment-unconfirmed-dec12-BY8pqi/qualification`, JUnit SHA-256은 `efb4a0a08593dcfbd4c63be0e19ff003a42b7ff2e4fa8e1823d60876ca9bce97`다.

`d1bf7bc`에서는 이미 완료된 첨부를 재전송할 때 DB의 권한과 기존 응답을 확인한다. 전용 TLS PostgreSQL·OpenBao·Versity에서 키 서비스 자격을 철회하자 해당 재요청은 200, 신규 업로드와 다운로드는 503이었다. 기존 암호문은 일치했고, 내용·파일명 충돌과 다른 상담방 접근을 거부했다. 상담방 권한과 쓰기 차단을 포함한 상담 앱 시험 20개, 실제 저장소 연동 3개가 통과했다. 기존 장시간 시험의 가용성 판정에는 이번 재전송 결과를 합산하지 않았다. [첨부 업로드 재요청 근거](onprem-encrypted-attachments-2026-12-05.md#완료된-첨부-업로드의-재요청)

`50132f6`의 45분 재시험은 쓰기 미확정 0건, 기존 첨부의 S3 TLS 읽기 오류 1건으로 종료했다. 오류 당시 Agent 토큰 파일 변경은 관측되지 않았다. 저장소 정리를 확인했다. 이후 실제 인증서 호스트명 불일치와 연결 종료를 구분하는 진단을 추가했다. 장시간 읽기 오류의 상세 원인은 미확인이다. [중계와 장시간 시험 근거](onprem-encrypted-attachments-2026-12-05.md#로컬-시험-중계의-tls-대기와-장애-관측)

12월 13일에는 독립 TLS PostgreSQL 두 대, OpenBao, 저장소의 직접 TLS 경로로 첨부 이전과 원본 복귀를 확인했다. 자격 교체·접근 거부 4개, 상담 데이터 왕복 3개, 버전 보존과 감사 원장 복원 17개가 통과했다. 버전 보존이 빠진 전용 버킷에는 원장 쓰기를 차단하고 기록 0건을 확인했다. 별도 서비스 설정에서 등록 CA는 연결되고 다른 CA는 거부됐다. 고객 소유 운영 자원에서의 인수는 남아 있다. [저장소 직접 TLS와 원장 근거](onprem-encrypted-attachments-2026-12-05.md#12월-13일-저장소-직접-tls와-첨부-왕복)

같은 날 각각 45분 동안 직접 TLS는 2,336회 성공·응답 불가 0건, 첫 중계는 2,367회 성공·S3 TLS 읽기 오류 1건이었다. 진단을 추가한 중계 재시험은 2,439회 성공·응답 불가 0건이다. 중계 오류의 원인은 미확정이다. 컴포넌트 자격 교체와 로컬 가용성의 증거로 기록했다. [실행별 수치와 상태 해시](onprem-encrypted-attachments-2026-12-05.md#45분-직접-tls와-중계-비교)

## 공통 검증

개인 저장소 Linux CI의 `0940e4e`에서 Python 3.11·3.14 각각 2,152개, 콘솔 128개와 빌드·서식이 통과했다. 출발지와 목적지의 고객 자격은 같은 운영 계획·배포·기간으로 결속한 별도 기록을 요구한다. [Linux CI](https://github.com/sangmu1126/sova-test/actions/runs/48892998734) · [이전 종합 기록](six-theme-qualification-2026-12-07.md)

`86ec257`에서 Python 3.11과 3.14가 각각 2,158개, 콘솔이 128개 시험과 빌드·서식을 통과했다. [Linux CI](https://github.com/sangmu1126/sova-test/actions/runs/48943684533)

`5849d8e` 고정 소스로 별도 실제 TLS PostgreSQL에서 주요 계약 152개, 복구 13개, 플랫폼 세션 24개를 통과했다. 주요 계약의 환경 의존 시험 5개는 제외했다. 세 실행에서 체크아웃 일치와 DB 시계·종료·파일 정리를 확인했다. 원문은 `local-dev-records/sova-final-native-regression-dec12-Rfrsqf`에 있다.

## 플랫폼 자격 회수의 검증 범위

로컬 통합 시험이 기존 지역 관측기를 찾지 못했을 때 게이트는 출발지 활성 상태에서 변경을 보류했다. 이 실행은 Kubernetes·Keycloak·Versity·TLS PostgreSQL의 시작을 통과했으며 실제 자격 회수 전 단계에서 멈췄다. 시험용 위치 선언은 격리된 로컬 프로필에만 연결했다. 이 시험에서 확정할 수 있는 범위는 플랫폼 권한 회수와 고객 운영이다. 지역별 데이터 배치와 출발 공급자의 물리적 독립성은 별도 관측을 요구한다. 첫 보류 보고서는 `local-dev-records/sova-platform-owned-sequential-dec12-Q4UJGV/qualification`에 있으며 SHA-256은 `a46d016eba8b88b27e6053d2c72d42b1f8fdb3fec16f2c50c30cacf9e12615c0`다.

`ae4188c`의 별도 TLS PostgreSQL 시험에는 제어 DB와 업무 대상 DB를 분리했다. 기존 회수 코드에서 대상 DB의 플랫폼 세션만 종료했다. 같은 DB의 고객 연결과 다른 DB의 기존 연결은 유지됐고 새 플랫폼 로그인은 거부됐다. 두 DB를 비교한 뒤 회수 SQL 변경 후보를 되돌리고 회귀 시험을 남겼다. 세션·권한 회귀 24개, 소스·시계 대조와 전용 DB 정리를 확인했다. 원문은 `local-dev-records/sova-platform-scoped-retirement-dec12-ozBDPs/qualification`, 보고서 SHA-256은 `551c1b07540acb4dba20a655812b5800ef36856faa0fefb9295699c8632e3855`다.

`e128b99`의 재실행에서는 Keycloak의 관리 준비와 로그인 응답까지 확인했으나 첫 시험 영역을 생성하는 요청이 15초 안에 응답하지 않았다. 생성 요청의 결과는 미확정으로 두고 재전송하지 않았다. 로컬 전용 시험에 한해 단일 요청 상한을 45초로 설정했다. 운영 인증 설정과 기존 게이트 기준은 같은 값을 사용한다. 원문은 `local-dev-records/sova-platform-exit-fixture-proof-dec12-d04Xlj/qualification`, 실행 보고서 SHA-256은 `c1c57a6024ff589bb4a64a442ec331b2aa4a15398d9fcc46ed271b5292cc4c7c`다.

별도 로컬 Keycloak에서 45초 상한으로 인증 서버 관리 준비, 관리자 토큰 1회 발급, 시험 영역 1회 생성과 독립 조회를 확인했다. 준비까지 88초, 첫 쓰기와 조회는 5.596초가 걸렸다. 전용 컨테이너를 제거했다. 이 결과는 인증 시험 설정의 동작 근거다. 원문은 `local-dev-records/sova-keycloak-owned-cold-admin-dec12-wwfKbc`, 보고서 SHA-256은 `c66800fa572b352aaeee5b86a9d9d051b1065800f6336b540959d2e0fc58b480`다.

`00f7f34`의 최종 전용 kind·TLS PostgreSQL·Keycloak·Versity 조합에서 플랫폼 자격 회수와 독립 운영 시험 1건을 통과했다. Kubernetes·DB 로그인·IdP 로그인·객체 저장소 접근이 거부되고 기존 플랫폼 DB 세션은 0개였다. 고객 자격으로 시크릿을 갱신한 새 버전을 배포하고, 새 연결로 업무 행을 저장하고, 백업을 별도 DB에 복원해 데이터 일치를 확인하고, 사용자 비밀번호 변경 후 로그인했다. 고객 작업 뒤 플랫폼 자격 거부를 같은 방식으로 다시 확인했다.

로컬 프로필에서 `PLATFORM_EXIT_VERIFIED`는 PASS, `PROVIDER_EXIT_VERIFIED`는 UNKNOWN이다. 데이터 위치는 로컬 시험용 선언을 사용했으며 실제 물리 위치 정책과 운영 자격은 검증 범위에 포함하지 않았다. 소스 지문·DB 시계·DB 파일과 전용 컨테이너·볼륨 정리를 확인했다. 원문은 `local-dev-records/sova-platform-final-owned-dec12-wB1mfy/qualification`에 있다. 업무 보고서 SHA-256은 `4781d1771061618a39d74442c1eae0ac37e1b30d29dd61398942b29885fd154c`, 실행 보고서는 `df30d377f463ba892a8d2c109c372463c889fc670df420ec45dc94af9be8a1a0`다.

## Kubernetes 지정 격리와 복귀

`6843065`의 격리 정책 생성·비교 로직으로 로컬 전용 kind에서 Pod 네 개를 띄워 새 TCP 연결과 고정 HTTP 응답을 확인했다. 각 단계에서 기대한 상태가 두 번 연속 관측돼야 통과로 처리했다.

| 적용 범위 | 차단된 새 연결 | 유지된 연결 | 정책 해제 후 |
| --- | ---: | ---: | --- |
| API 단독 | 4 | 4 | 8개 모두 복구 |
| API와 작업자 | 6 | 2 | 8개 모두 복구 |

두 시나리오 모두 정책의 정확한 이름·UID·선택 조건을 다시 읽고 출발 워크로드가 계속 준비 상태이며 Pod UID가 바뀌지 않았음을 확인했다. 측정 명령의 전송 미확인 26회는 네트워크 거부 집계에서 제외했다. 같은 대상의 이전 실행은 연속 관측 조건을 충족하지 못해 실패로 보존했다. 이번 시험 범위는 지정 워크로드의 새 TCP 연결이다. 정책을 적용·해제했고 마지막에 전용 kind 컨테이너를 제거했다.

원문은 `local-dev-records/sova-kind-verified-edges-dec12-UNdGlw/containment.json`, SHA-256은 `7996548b9bb6bf6dda13da6509fba7ab2440aa075852cba17d3ffc1e08c41b74`다.
