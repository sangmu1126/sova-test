# AI 리소스 관리와 데이터 레지던시

상태: 위치 admission 정책과 Bedrock·vLLM·llama.cpp 텍스트 호출 경로를 구현했다. 개인 AWS Bedrock과 로컬 llama.cpp의 합성 요청을 검증했다. 운영 모델의 품질과 공급자의 전체 데이터 경계는 별도 인수가 필요하다.

## 책임과 첫 범위

Sova는 관리형 AI 플랫폼 전체를 복제하지 않는다. 추론·검색·메모리·도구·로그별 의존성을 조사하고 허용된 실행 구성을 선택·검증·전환한다. 첫 자격 대상은 Bedrock 텍스트/채팅 경로와 고객 경계 내 vLLM 추론이다. 정확한 모델·배포·버전·digest·라이선스·하드웨어를 등록한 후 지원을 판정한다. Gemini Enterprise Agent Platform·Azure AI Foundry는 기능별 후속 어댑터다.

다운로드 권한이 없는 모델, 숨겨진 관리형 agent 상태, 임의 메모리 export, 모든 모델의 tool/구조화 출력 호환성, 멀티모달 실시간 무중단 전환을 가정하지 않는다.

## 위치 판정 단위

| 차원 | 포함 대상 |
| --- | --- |
| 저장 | 문서·대화·메모리·embedding·캐시·로그 |
| 처리 | 추론·embedding·검색·평가·콘텐츠 검사 |
| 전송 | 모델 endpoint·도구·외부 검색·지원 경로 |
| 복제 | backup·DR·지역 간 복제 |
| 접근 | 운영자·고객 관리자·외부 지원 주체 |
| 삭제 | 원본·파생 자료·캐시·backup의 보존 종료 |

레지던시, 접근 통제, 관할·주권 요구는 서로 다른 조건이다. 암호화·사설망은 금지된 처리 위치를 허용하지 않는다. 설정에서 확인한 사실과 provider 계약으로만 확인할 수 있는 처리를 구분하고 근거·수집 시각·유효기간을 남긴다.

## 정책·실행 경계

고객 데이터 경계에 복수 AI Gateway와 OPA 정책 엔진을 둔다. 앱은 provider 자격을 보유하지 않고 승인한 Gateway만 호출한다. 인증된 tenant/app·데이터 등급·용도·정책 revision·모델 배포·허용 위치·도구·토큰·금액 예약·기한·보존·fallback을 평가한다. 클라이언트의 등급 주장을 신뢰하지 않고 불확실하면 제한하거나 보류한다. DLP의 미탐지를 전송 허가로 쓰지 않는다.

서명된 불변 정책·routing bundle을 시험·승인·배포하고 각 인스턴스 수신과 실제 거부 동작을 검증한다. 오래된 폐기 상태의 허용 유예는 정책으로 제한한다. 원문 prompt/응답은 기본 감사 로그에서 제외한다. Sova 자신의 AI 분석도 같은 전송 정책을 적용한다.

네트워크는 DNS·redirect·도구·proxy·metadata·관리망까지 평가한다. 모델 서비스의 서버 측 web tool처럼 guest egress 외부에서 실행되는 경로도 포함한다. AI Gateway 장애 때 금지한 지역·외부 모델로 자동 fallback하지 않는다.

## 기능·품질 이전

provider/model/deployment/API·기능·처리 가능 위치 집합·보존·quota·가격·지원 종료 근거를 등록한다. 같은 배포 참조의 내부 모델 변경 가능성도 기록한다. 위치는 자원 region 하나로 추정하지 않는다. 실제 provider별 endpoint·배포 방식의 검증이 선행되어야 한다.

정제한 대표 데이터로 정확성·구조화 출력·도구 권한·안전성·지연·처리량·품질 기준을 비교한다. RAG 인덱스·embedding 모델 변경·메모리·tool 실행 상태는 별도 이전 단위다. 진행 중 agent 작업은 중복 외부 효과 없이 checkpoint·재개·취소할 수 있는 경로만 전환한다.

원문을 반출할 수 없으면 AI·샌드박스·자료·관측도 고객 경계에 배치한다. 목적지 용량·모델 권리·품질이 충족되지 않으면 변경을 보류한다. 로컬 추론이라는 이유로 자동 안전 판정을 부여하지 않는다.

## 2026-11-02 구현 경계

정확한 app/environment와 다섯 데이터 단계의 위치 규칙·목적·기능·입력 한도를 비교하는 domain model과 `AIGateway` 호출 경계를 추가했다. 서버 분류·정책/endpoint 인증 callback·요청 endpoint ID·배포 revision에 결합하고 dispatch 직전 권한·만료·변경을 재검사한다. 네트워크 결과가 불명확하면 다른 공급자에 재전송하지 않는다.

당시에는 신뢰된 provider port를 주입하는 계약·거부 시험을 사용했다. 상담앱의 미연결 summary는 503을 반환한다.

## 2026-12-05 호스팅 API

`SOVA_APPROVED_AI_SETTINGS_FILE`에는 서비스 실행 계정이 소유한 `0600` 일반 파일의 절대 경로를 넣는다. Kubernetes Secret의 심볼릭 링크를 직접 읽지 않으므로 실행 계정에 별도 일반 파일을 제공한다. 이 서비스는 업무 데이터를 `restricted`로 판정한다. 실행 경로와 자격 증명은 배포 운영자가 등록한다.

| 설정 키 | 입력 |
| --- | --- |
| 최상위 | `daily_dispatch_limit`, `routes`, 선택 키 `dispatch_budget` |
| 경로 | `tenant_id`, `application_id`, `environment_id`, `endpoint_id`, `provider`, `subjects`, `purpose`, `policy`, `facts`, `transport` |
| 정책 | `id`, `revision`, `rules`, `issued_at`, `valid_until`, `max_input_bytes` |
| 배포와 관측 | `rules`, `observed_at`, `valid_until`, `evidence_sha256`, `deployment_sha256` |
| Bedrock 전송 | `model_arn`, `profile_models`, `max_tokens`. 단일 리전 모델이면 `profile_models`는 빈 목록, 추론 프로필이면 승인한 foundation-model ARN 목록을 기록한다. |
| 사설 모델 전송 | 등록한 `vllm` 또는 `llama-cpp` 공급자와 `origin`, `model`, `ca_file`, `ca_sha256`, `token_file`, `max_tokens`. 인증서와 토큰은 별도 소유자 전용 파일에 저장한다. |

`rules`에는 `processing`, `storage`, `logging`, `replication`, `support_access`마다 확인한 위치 식별자 목록을 넣는다. 조사하지 않은 단계는 인수 전까지 등록을 보류한다. `facts`의 해시는 운영자가 확인한 증빙과 배포를 참조한다. 공급자 증빙 문서의 내용 인증과 모델 가중치의 원격 검증은 별도 인수를 사용한다.

등록한 `ai_invoker` 신원은 `GET /v1/tenants/{tenant}/applications/{app}/environments/{env}/ai/{endpoint}`에서 정책·배포 해시를 읽는다. 같은 주소에 `POST`로 `{request_id, deployment_revision, policy_digest, text}`를 보낸다. 이 호출 전용 역할에는 계획과 검증 근거의 읽기 권한이 없다. Bedrock 추론 프로필의 모델 목록이 바뀌면 전송을 멈춘다. 조직 IAM에도 같은 목적지 모델 ARN과 지역을 제한한다. [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html) · [추론 프로필 조회](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetInferenceProfile.html) · [vLLM Chat Completions](https://docs.vllm.ai/en/stable/serving/openai_compatible_server/)

PostgreSQL은 같은 앱의 요청 ID를 한 번만 예약한다. 재전송, 리다이렉트, 다른 공급자 자동 전환을 차단한다. 응답 유실 시 해당 ID의 실행 여부는 미확정으로 남는다. 예약 원장에는 원문·응답·인증 토큰을 저장하지 않는다.

`dispatch_budget`을 둘 때는 `daily_output_tokens`와 `unresolved_requests`를 함께 지정한다. PostgreSQL은 동일 앱의 모든 환경에서 UTC 일일 호출 수와 요청마다 예약한 최대 출력 토큰을 같은 트랜잭션으로 확인한다. 60초 이내에 예약됐고 검증 기록이 없는 건수도 함께 제한한다. 미확정 요청의 일일 예약량을 반환하지 않는다. 이전 설치의 예약량이 없는 행은 요청당 512토큰을 사용한다. 설정을 추가하지 않으면 기존 호출 수 제한을 유지한다. 출력 토큰 예약은 사용량이나 청구액의 실측과 별도로 기록한다.

로컬에서 실제 TLS와 PostgreSQL에 모델 프로토콜 시험 서버를 연결했다. 개인 AWS에서는 Bedrock 프로필이 `ACTIVE`이고 서울을 포함한 처리 후보 리전이 6개임을 확인했다. 승인된 합성 문장 한 건을 테스트 신원, 운영과 같은 Sova API, 실제 PostgreSQL 예약과 Bedrock `Converse`로 보냈다. 응답은 정상 완료됐고 같은 요청 ID는 HTTP 409로 거부돼 공급자 호출은 한 번이었다. 시험의 출력 한도는 64토큰이었으며 기존 모델의 실제 자격·지역 목록을 사용했다. 테스트 신원과 처리 외 데이터 단계의 위치 값은 시험 입력이었다. 고객 레지던시, 모델의 반복 품질, 실제 vLLM 추론 또는 AI 패치 배포를 별도로 검증한다.

### 2026-12-07 개인 온프레미스 추론 검증

공개 SmolLM2-135M-Instruct의 기준 리비전 `12fd25f77366fa6b3b4b768ec3050bf629380bac`과 가중치 SHA-256 `5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c`를 고정했다. 네트워크가 없는 ARM64 컨테이너의 Transformers CPU 엔진에서 합성 문장으로 실제 추론했고, 외부 IPv4 시험 주소에 대한 경로 부재를 확인했다. 결과는 토큰 수와 응답 지문만 보존했다. 이 검증은 해당 모델의 로컬 연산과 실행 환경에 대한 관측이다.

`tests/qualification_postgres.py --suite ai`는 실제 TLS PostgreSQL의 호출 예약, 정책 차이 차단, 중복 거부를 실행한다. 격리한 vLLM을 실제 호출하려면 `--local-vllm-config`로 루프백 HTTPS와 CA·토큰의 비공개 파일 참조, 증거와 배포 지문을 전달한다. 실제 모델의 성공 카운터와 같은 요청의 두 번째 호출 거부를 함께 대조한다. 초기 vLLM 시도는 제한 시간 내 기동을 완료하지 못했다. Transformers 실측과 프로토콜 시험은 해당 vLLM 시도의 통과 근거로 합산하지 않는다. 원문은 `local-dev-records/sova-local-vllm-20261207`에 보존했다. [ARM64 vLLM 실행 환경](https://docs.vllm.ai/en/stable/getting_started/installation/cpu/) · [모델 카드](https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/tree/12fd25f77366fa6b3b4b768ec3050bf629380bac)

동일한 HTTPS 전송 경계를 사용하는 `llama-cpp`를 별도 등록 공급자로 추가했다. 공식 ARM64 서버 manifest `sha256:bb8da3bef51be031a8a4e856c589950ebbd9b3078128a4ef76fe43ad264d937f`와 모델의 GGUF 변환본을 고정했다. 이 실행은 실제 컨테이너의 루프백과 TLS를 사용하고, 별도 IPv4·IPv6 경로와 공개 포트를 두지 않았다. 대상이 아닌 데이터 위치는 요청 전에 차단됐다. 허용된 한 요청에서 모델 토큰 카운터가 16 증가했고 같은 요청의 두 번째 호출은 HTTP 409로 거부됐다. 두 번째 호출 후 카운터는 그대로였으며 PostgreSQL 예약 1건에 입력 원문이 남지 않았다. 실제 모델을 포함한 시험 21개가 통과했고 모델·릴레이·DB 시험 자원은 제거했다.

첫 실제 실행에서는 모의 시험과 동일 tenant를 사용해 일일 호출 제한에 걸렸다. 실제 모델 시험을 별도 tenant로 등록해 재현했으며 제한 정책은 유지했다. `--local-model-config`로 사설 모델 설정을 전달한다. 고객의 로그·검색·장기 데이터 경계, 모델 품질 및 장시간 처리량은 별도 인수다. 원문은 `local-dev-records/sova-llama-cpp-20261207/trial-b`에 있다. [llama.cpp 서버](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md) · [GGUF 변환본](https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/tree/09816acd5d99df7be770d85ea30822623dab342c)

후속 시험에서 로컬 모델 HTTPS 요청 전체 시간을 최대 15초로 제한했다. 엔드포인트 증거의 남은 시간이 더 짧으면 그 시각에 중단한다. 실제 TLS 서버가 헤더를 보낸 뒤 본문을 지연시켰을 때 호출은 실패하고 PostgreSQL 예약이 남아 재전송을 막았다. 실제 로컬 모델을 포함한 22개 시험이 통과했다. 원문은 `local-dev-records/sova-llama-cpp-20261207/trial-c`에 있다.

### 문서 분류 품질의 최소 시험

동일한 인증 API와 PostgreSQL 예약을 통해 합성 고객지원 문장 6건을 고정 분류표로 시험했다. 합격 조건은 전체 응답과 정확한 분류 5건 이상이다. 일곱 번째 요청은 한도에서 거부된다. 결과에는 응답 상태·시간·정오만 남기고 입력과 출력 원문은 제외한다.

| 실행 | HTTP 200 | 정확한 분류 | 판정 |
| --- | ---: | ---: | --- |
| SmolLM2 135M, 로컬 컨테이너 | 6/6 | 0/6 | 미달 |
| Qwen2.5 0.5B, 로컬 컨테이너 | 5/6 | 1/6 | 미달 |
| Qwen2.5 1.5B, 로컬 컨테이너 | 0/6 | 0/6 | 기한 초과 |
| Qwen2.5 1.5B, 로컬 Mac Metal | 6/6 | 3/6 | 미달 |
| Qwen2.5 7B, 로컬 Mac Metal | 6/6 | 5/6 | 합성 기준 충족 |

Metal 실행은 로컬 TLS와 프로세스의 외부 IPv4·IPv6 연결 차단을 사용했다. 7B 실행의 응답 시간은 약 0.72~1.30초였으며 일곱 번째 요청은 차단됐다. 고정 주제 6건 중 5건에 대한 합격 기준이다. 고객 품질 또는 데이터 위치 자격은 발급하지 않았다. 앞선 7B 초기 실행에서는 전용 DB 준비 시간과 비공개 파일의 모드·경로 검증에서 중단됐고 설정을 바로잡은 뒤에 모델 요청을 비교했다. 원본은 `local-dev-records/sova-llama-cpp-20261207/trial-quality-c`, `sova-qwen-cpu-20261207`, `sova-llama-metal-20261207/native-b`, `sova-qwen-7b-metal-20261207/native-d`에 있다. [Qwen 7B 고정 모델 리비전](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/commit/293ca9a10157b0e5fc5cb32af8b636a88bede891) · [llama.cpp b13026](https://github.com/ggml-org/llama.cpp/releases/tag/b13026)

세 언어의 합성 문장 54건으로 다시 평가했다. 영어는 17/18건, 한국어와 일본어는 각각 15/18건을 맞혔다. 세 언어 모두 각 분류에서 6건 중 4건 이상을 맞혔고, 인증 API의 54건은 모두 성공했으며 55번째는 한도 초과로 HTTP 422를 반환했다. 실제 TLS PostgreSQL의 영속 예약은 54건이었다.

첫 다국어 실행은 모델 정답 수는 같았지만 VM DB 시계와 조회 시간 기준을 통과하지 못했다. 같은 모델과 입력을 Mac의 별도 네이티브 TLS PostgreSQL로 반복해 시계 전후 대조와 시험 7건을 통과했다. 시험 DB와 모델 프로세스를 정리했다. 이번 결과는 합성 입력의 최소 품질 기준을 충족하며 고객 품질 및 위치 증명은 발급하지 않았다. 원문은 `local-dev-records/sova-qwen-7b-metal-20261207/native-multilingual-c/qualification`에 있다.

추가 호출은 별도 승인을 받은 뒤에만 실행한다. [옵트인 실환경 시험](../../tests/integration/test_bedrock_text_personal_live.py)은 정확한 개인 계정, 전용 PostgreSQL, 비공개 시도 파일, 보존된 목적지 리전 목록을 요구한다. 시도 파일은 최초 전송 직전에 생성하며 같은 파일을 쓰는 실행은 다시 전송하지 않는다.

## 실제 응답 검증 기록

호출 예약과 검증한 응답을 따로 기록한다. 플랫폼은 응답 형식·모델·정책을 다시 확인한 뒤 같은 앱·요청·배포·정책의 예약에 검증 시각을 추가한다. PostgreSQL 시각으로 유효기간을 검사한다. 결과 검증 기록이 저장되어야 응답을 전달하며, 저장 뒤 권한과 기한을 한 번 더 확인한다.

호출 예약만 남은 요청은 공급자가 처리했는지 확정할 수 없다. 같은 요청 키로 공급자를 다시 호출하지 않으며, 오래된 예약에는 검증 기록을 소급하지 않는다. 검증 시각은 서버에서 응답을 확인한 근거다. 응답 전달과 사용자 수신은 별도로 확인한다. 원장에는 프롬프트, 응답 본문, 자격증명 또는 본문의 해시를 보관하지 않는다.

실제 TLS PostgreSQL과 로컬 HTTPS 모델 시험 경로에서 정상 응답·리디렉션 거부·검증 기록 저장 실패·같은 요청 재시도 거부·타 테넌트 조회 거부를 확인했다. AI 시험 46개를 통과했고 외부 공급자 1건과 별도 모델을 쓰는 2건은 이번 실행에서 제외했다. 원본은 `local-dev-records/sova-ai-response-receipts-20261207-ANMcON`에 있다.

## Gemini Enterprise Agent Platform의 관할 고정 텍스트 경로

`vertex-gemini`의 등록에는 프로젝트, `eu` 또는 `us`, 첫 번째로 지원하는 Gemini 3 계열 텍스트 모델, 정확한 응답 모델 버전, 고정 CA 지문과 자격 파일을 넣는다. URL은 제품이 계산한다. 예를 들어 `eu`는 `aiplatform.eu.rep.googleapis.com`의 `generateContent`에만 연결한다. 처리 위치의 등록 근거는 해당 관할 하나와 일치해야 한다. 네트워크 경로·저장·로그·지원 접근은 고객 정책과 별도로 확인한다. 이번 범위에 전역·아시아 단일 리전 추론은 포함하지 않았다. [관할별 엔드포인트](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/locations) · [Google 데이터 레지던시](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/data-residency)

자격 파일에는 같은 프로젝트와 관할, 한 시간 이내에 만료되는 액세스 토큰을 넣는다. 현행 레지던시 정책과 공급자 근거의 등록 담당자는 실행 주체와 분리한다. 등록된 텍스트만 한 번 예약하고 송신한다. 토큰 한도를 초과하거나 응답 버전이 다르면 결과를 전달하지 않는다. 전송 뒤 권한·기한이 달라져도 결과는 반환하지 않으며, 예약은 같은 요청의 재송신을 막는다. [Gemini `generateContent` 계약](https://docs.cloud.google.com/gemini-enterprise-agent-platform/reference/models/inference)

실제 TLS PostgreSQL과 Sova API에 Gemini 프로토콜 시험 응답을 붙여 잘못된 관할·만료 토큰, 고정 URL, 다른 모델·도구 응답·한도 초과·리디렉션·전송 중 권한 회수를 검증했다. 22개 통과, 별도의 실제 로컬 모델을 요구하는 2개는 이 실행에서 제외했다. Google 모델은 호출하지 않았다. `local-dev-records/sova-vertex-gemini-protocol-20261207-b`에 원본을 남겼다.

## Azure Foundry 배포 선언 수집

`discover-azure-arm`은 등록된 Foundry 계정의 리전과 하위 모델 배포의 SKU를 Azure Resource Manager에서 읽을 수 있다. 비공개 등록 파일에 `kind: Microsoft.CognitiveServices/accounts/deployments`, `account`, 배포 `name`, 정확한 리소스 경로를 고정한다. 토큰에는 해당 계정과 배포의 읽기 권한만 필요하다. 계정 응답을 확인한 뒤 권한과 기한을 다시 검증하고 하위 배포를 조회한다. [계정 조회 계약](https://learn.microsoft.com/en-us/rest/api/microsoftfoundry/accountmanagement/accounts/get?view=rest-microsoftfoundry-accountmanagement-2025-06-01) · [배포 조회 계약](https://learn.microsoft.com/en-us/rest/api/microsoftfoundry/accountmanagement/deployments/get?view=rest-microsoftfoundry-accountmanagement-2025-06-01)

SKU의 선언은 전역, 공급자가 지정한 데이터 영역, Azure 지리 단위로 읽는다. 지역 SKU에서도 같은 지리 단위의 여러 리전을 사용할 수 있다. 등록의 계정 리전과 실제 추론·저장·보관 위치는 별도 근거가 필요하다. 미등록 SKU에는 처리 범위를 부여하지 않는다. 합성 ARM 응답으로 검증했으며 실제 Azure 호출과 추론은 이 시험에 포함하지 않았다. [Microsoft Foundry 배포 유형](https://learn.microsoft.com/azure/ai-foundry/foundry-models/concepts/deployment-types)

### 한국·일본 지리 단위의 Azure OpenAI 텍스트 경로

`azure-openai`는 현행 경로의 `arm` 등록에 정확한 구독·리소스 그룹·계정·배포 이름·리전·배포 ID를 요구한다. 처리 범위는 `azure-korea` 또는 `azure-japan`이다. 한국·일본 각 리전의 배포에서 단일 리전보다 넓은 Azure 지리 범위를 정책이 허용해야 한다. 저장·로그·복제·지원 접근은 별도 근거를 등록한다. [Azure 배포 유형과 처리 경계](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types) · [데이터와 보관 정책](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy)

사용자 텍스트를 보내기 전에 계정과 배포를 ARM에서 읽는다. `Standard` SKU, 정상 상태, 자동 모델 업그레이드 금지, 공용 네트워크 차단, 로컬 키 인증 비활성, 등록 모델 설명 지문과 API 호스트 일치가 필요하다. ARM 읽기와 모델 추론의 토큰 파일과 audience를 분리한다. 모델 호출은 계정의 `openai.azure.com` 고정 주소에만 HTTPS로 보내며, `store: false`와 출력 길이 제한을 적용한다. 리디렉션·임의 호스트·다른 모델로 자동 전환하는 경로는 없다. [Azure OpenAI v1 Chat API](https://learn.microsoft.com/en-us/azure/foundry/openai/latest)

실제 TLS PostgreSQL과 서비스 API를 사용해 API 모의 응답에서 전역 SKU, 공개 네트워크 전환, 배포 호스트·모델 변경, 자동 업그레이드, 관리 토큰의 추론 재사용을 차단했다. 정상 경로의 요청과 결과 모델 불일치를 각각 확인했다. Google·Azure와 기존 텍스트 정책 시험 39개가 통과했고 실제 로컬 모델 시험 2개는 별도로 실행했다. 원문은 `local-dev-records/sova-azure-openai-protocol-20261207-a`에 있다. 실제 Azure 계정·추론에 연결하지 않았으며, 고객 사용 전 Private Link 경로와 Entra 최소 권한, Azure 지리·보관 정책을 인수한다.

### 실제 로컬 모델 응답의 검증 원장

2026-12-07에 고정한 Qwen2.5 7B 모델을 외부 통신이 차단된 Mac 프로세스에서 다시 실행했다. 검증된 TLS PostgreSQL에 합성 질의 54건의 실행 예약과 응답 검증을 각각 54건 남겼다. 검증 기록에는 요청 ID와 검증 시각만 보존했다. 54건 중 47건이 정답이었고 한국어·영어·일본어별 최소 정답 기준도 충족했다. 55번째 요청은 한도에서 거부됐고, DB는 클라이언트 인증서가 없는 연결을 거부했다.

스위트는 7개 통과·1개 제외였으며 DB 시계 검증과 시험 모델·DB 정리를 확인했다. 제외는 이번 실행에 선택하지 않은 영어 6건 프로필이다. 최초 실행은 설정 파일 권한 검사에서 중단됐고, 파일 생성 권한을 제한한 뒤 동일 기준으로 다시 실행했다. 검증 범위는 이 합성 분류와 저장된 감사 기록이다. 원문은 `local-dev-records/sova-local-model-audit-20261207-{rVU2Rj,setZGy}`에 있다.

감사자는 `GET /v1/tenants/{tenant}/applications/{application}/environments/{environment}/ai/{endpoint}/receipt?request_id=...`에서 지정한 요청을 조회한다. `reserved`는 실행 예약이 남았다는 뜻이며, 모델 처리 결과는 미확인 상태다. `validated`는 검증된 응답이 원장에 기록됐다는 뜻이다. 클라이언트 수신 여부는 별도다. 응답에는 요청 ID, 시각, 정책·배포 지문만 표시한다. 환경 귀속을 기록하기 전의 요청은 중복 실행 방지와 예산 집계에 유지한다.

실제 TLS PostgreSQL에서 감사자 조회, 다른 역할·테넌트·앱·환경·엔드포인트 거부, 검증된 응답과 예약 상태 구분을 확인했다. AI 경계 시험 46개가 통과했고 3개는 실제 모델을 연결할 때만 실행하는 시험이라 이 스위트에서 제외했다. 원문은 `local-dev-records/sova-native-qualification-20261207-Z6Gs1q/ai-retest`에 있다.

후속 실제 TLS PostgreSQL 시험에서 다른 환경의 동시 요청이 하나의 앱 예산을 공유하고, 미확정 예약과 출력 예약이 각각 한도에 도달하면 모델을 호출하지 않는 것을 확인했다. 기존 예약의 보수적 집계와 감사자의 예약 출력 한도 조회도 검증했다. 47개 통과, 실제 모델 조건부 3개 제외였다. 원문은 `local-dev-records/sova-ai-output-budget-20261208-kbE3p4`에 있다.

### 2026-12-12 ARM64 vLLM 기동 확인

고정한 vLLM 0.21.0 ARM64 이미지에 캐시한 공개 SmolLM2 모델을 읽기 전용으로 연결했다. Docker의 외부 네트워크와 공개 포트를 없애고 기본 보안 프로필, 비루트 사용자, 2코어와 4GiB 상한을 적용했다. 프로세스는 기동 로그를 남겼으나 900초 준비 시간 안에 HTTPS 상태 요청에 응답하지 않았다. 종료 기록에 OOM은 없었으며 준비 실패 원인은 확정할 수 없다. 이 실행에서는 모델을 호출하지 못했고 전용 컨테이너와 TLS 중계기를 제거했다.

앞서 다른 실행에서 검증한 llama.cpp 응답은 그대로 보존한다. vLLM의 준비 기간과 제약은 별도로 평가하며, 이전 모델의 성공 기록을 vLLM 자격에 사용하지 않는다. 실행 원문은 `local-dev-records/sova-vllm-dec12-cxNcVi/vllm`에 있다. [vLLM 공식 ARM64 CPU 문서](https://docs.vllm.ai/en/v0.21.0/getting_started/installation/cpu/)

별도 300초 진단에서는 컨테이너 내부 TCP에 8회 연결을 시도했으며 모두 응답이 없었다. 프로세스 스택은 토치·모델 설정·벤치마크·OpenAI 진입점 import 사이에서 바뀌었다. 마지막 표본의 CPU 사용률은 약 98%였고 OOM은 없었다. TLS 중계에 닿기 전에 내부 API가 열리지 않은 상태였으며, 특정 라이브러리나 모델 초기화 실패로 원인을 확정하지 않았다. 시험 컨테이너와 중계기는 제거했다. 원문은 `local-dev-records/sova-vllm-diagnostics-dec12-3jC9bD/vllm`이다. 준비 상태와 스택 원문의 SHA-256은 각각 `c34eaf18a14f69ec3bbe77fbb1dde5499d62c171e49142819271efff14452488`, `1c37312e19dffb28f8a7f5a854ddce4490e92164e71415346d53a2a44420875b`다. [vLLM 진입점 원본](https://github.com/vllm-project/vllm/blob/v0.21.0/vllm/entrypoints/cli/main.py)

같은 이미지와 캐시 가중치로 OpenAI 서버 모듈의 직접 실행을 시험했다. CPU 백엔드가 선택됐지만 API 포트가 준비되기 전에 종료 코드 139가 발생했다. OOM은 관측되지 않았고 계측이 함께 활성화되어 있었으므로 종료 원인은 확정하지 않았다. 요청은 보내지 않았으며 컨테이너와 중계기를 제거했다. 원문은 `local-dev-records/sova-vllm-serve-module-dec12-AelmTg/vllm`, 로그 SHA-256은 `fd692ed424f3ce6fe292457ebf572910697088c2f9a49018b5a29b4dfbaf2f9d`다. [vLLM 서버 모듈](https://github.com/vllm-project/vllm/blob/v0.21.0/vllm/entrypoints/openai/api_server.py)

계측을 제거한 직접 실행에서 실제 CPU 가중치 로드는 26.29초가 걸렸다. 그 뒤 워커가 모델 준비를 시작했고 API는 엔진 응답을 기다렸다. 900초 한도까지 내부 TCP와 외부 루프백 HTTPS 모두 준비되지 않았다. 컨테이너는 살아 있었으며 OOM은 기록되지 않았다. 추론 요청은 보내지 않았고 컨테이너와 TLS 중계기를 제거했다. 원문은 `local-dev-records/sova-vllm-no-instrumentation-dec12-lQ8lXQ/vllm`에 있고 준비 표본 SHA-256은 `be78be76914253f11f496c6c17370b7e850777251175a899a6c0172e87ca2acb`다. [vLLM 0.21.0 CPU 모델 준비 코드](https://github.com/vllm-project/vllm/blob/v0.21.0/vllm/v1/worker/cpu_model_runner.py)

### 기존 원장의 토큰 예산 마이그레이션

이전 스키마 38개를 실제 PostgreSQL에 적용하고 기존 런타임 권한으로 검증 완료·미확정 예약을 각각 기록했다. 토큰 예산 마이그레이션 1개를 적용한 뒤 두 기록의 시각이 보존됐으며 재적용은 변경 0건이었다. 기존 요청당 512토큰을 집계하고, 다른 환경에서 같은 요청 ID를 재사용하거나 미확정·일일 예산을 넘기면 거부했다. 다른 테넌트의 요청은 통과했다. 공급자 호출 없이 DB 동작을 확인했고 시계 검사와 시험 DB 정리도 통과했다. 원문은 `local-dev-records/sova-ai-schema-upgrade-20261208-PHFb09`, 결과 SHA-256은 `5cb388c5b33b40978ff46f161157c5812f0fa04ad11cd2ea4ba6d436dd547595`다.

새 토큰 한도를 적용하는 배포에서는 이전 설정을 읽는 API 인스턴스의 신규 접수를 먼저 중지한다. 열려 있던 요청을 종료하거나 기존 예약 상태로 정리하고, 마이그레이션을 적용한 뒤 동일한 예산 설정과 배포 지문을 읽는 인스턴스만 새로 접수한다. 혼합된 설정으로 운영하는 동안에는 새 한도의 적용 여부를 판정할 수 없다.

같은 Qwen2.5 7B를 별도의 Mac 프로세스로 실행하고 공개 배포본의 두 가중치 해시를 다시 확인했다. IPv4·IPv6 외부 연결을 막은 상태에서 합성 질의 54건을 호출했다. 요청당 64토큰으로 총 3,456토큰을 예약했고, 같은 한도를 넘는 55번째 요청은 HTTP 422로 반환됐다. 예약과 검증 응답은 실제 TLS PostgreSQL에 각각 54건 남았으며 47건을 정확히 분류했다. 로컬 AI 시험 8개가 통과했다. 이번 프로필에서 고르지 않은 별도 시험 1개는 제외했다. DB와 모델 프로세스의 종료, DB 파일 제거, 클라이언트 인증서 없는 접속의 거부를 확인했다. 보고서 SHA-256은 `a525bb1bdf7e9cabdf97c08cc7c1847a169f968f4b352f621c8ebc378ce89496`이며, 원문은 `local-dev-records/sova-local-ai-token-budget-20261208-vhvPrb`에 있다.

### 2026-12-12 실제 로컬 모델 호출 재검증

`0d91614`에서 고정한 합성 검증 입력을 네트워크가 없는 Linux arm64 `llama.cpp`와 실제 TLS PostgreSQL에 연결했다. 허용 요청 한 건에서 모델 응답과 검증 원장 한 건을 확인했다. 같은 요청 ID의 중복은 HTTP 409였고, 정책에 위배된 요청은 모델에 보내기 전에 거부됐다. 예약에 입력 원문이 없었고 실제 모델의 출력 계측도 변경됐다. 제한된 외부 IPv4·IPv6 예시 주소는 해당 실행 네트워크에서 경로가 없었다. 시험 뒤 모델·릴레이·DB를 정리했다. 고객 데이터나 외부 모델은 사용하지 않았다.

원문은 `local-dev-records/sova-llama-verification-dec12-w6ivty`다. 실행 보고서 SHA-256은 `166e4c9b8be5725f0d5fd1b49e48b0ea412dd7c8e9f6c074b5a6c3b0a88c9854`, 디스패치 영수증 SHA-256은 `40a43db380931dd6a7e8a21d85159cd22f379b3507d2f16ecb7f42d070d24560`이다.

### 등록 전용 주소에 고정한 로컬 모델 연결

운영자가 신뢰 등록에 HTTPS 이름과 연결 IP를 함께 명시한다. 요청 소켓은 등록된 루프백·사설 주소에만 연결하고, HTTP Host와 TLS 서버 이름은 등록한 HTTPS 이름으로 검증한다. 이름에서 다른 IP를 다시 찾거나 시스템 프록시를 사용하지 않는다. 공인·링크 로컬 주소와 등록 IP가 다른 리터럴 주소는 요청 전에 거부한다. 이전에 이름만 등록한 로컬 모델은 IP를 함께 등록한 뒤 적용한다. `localhost`에는 기존 루프백 기본값이 적용된다. [HTTP Core TLS SNI](https://github.com/encode/httpcore/blob/master/docs/extensions.md)

`17b027c`의 실제 TLS PostgreSQL과 로컬 HTTPS 프로토콜 시험기를 사용해 DNS 조회로 해석할 수 없는 시험 이름의 연결, 정확한 Host와 서버 인증서 검증, 다른 인증서 이름 거부를 확인했다. 이름 검증이 실패한 요청의 입력은 상대 HTTP 애플리케이션에 도달하지 않았다. 선택한 28개 시험과 DB 시계·자원 정리가 통과했다. 모델 추론 자체는 이 시험 범위에 포함하지 않았다. 원문은 `local-dev-records/sova-pinned-ai-network-dec12-GQ9vWS/qualification`, 보고서 SHA-256은 `35ad72f3ffefb78dd9bfc77f4d3629dc1fa8005626bb13500afaeadb4b64c65d`다.

`33846e8`에서도 같은 고정 모델을 실제 로컬 `llama.cpp`와 TLS PostgreSQL에 연결했다. 사설 주소 고정 이후 합성 요청 한 건을 검증 원장에 남겼고, 중복은 HTTP 409, 정책 불일치는 호출 전에 거부됐다. 모델 컨테이너에 외부 네트워크와 공개 포트가 없었으며 시험 주소에 IPv4·IPv6 경로가 없었다. DB 시계와 전용 모델·릴레이·DB 제거를 확인했다. 원문은 `local-dev-records/sova-pinned-llama-dec12-pvXL4a`, 실행 보고서 SHA-256은 `7b735347715a759cffc697fcc95fb6404cecac99db6009693ac6530e277db2d9`다.

### ARM64 vLLM 샘플러 기동 실패 원인

같은 ARM64 이미지와 모델, 네트워크가 없는 실행, 쓰기 금지 루트와 `noexec` 임시 경로를 그대로 두고 준비 한도를 1,500초로 늘렸다. 모델 가중치는 해당 로그의 로더 단계에서 12.20초에 읽었다. CPU 샘플러의 초기화에서 PyTorch Inductor가 임시 경로에 생성한 공유 객체를 로드하지 못했다. 런타임 로그가 실행 제한에서 매핑이 거부된 이유를 기록했고, 내부 모델 포트와 루프백 TLS 준비를 확인하지 못했다. 컨테이너와 릴레이를 정리했다. 이전 실행의 일반 준비 실패와 이 실행에서 확인된 초기화 원인을 각각 보존한다.

원문은 `local-dev-records/sova-vllm-warmup-budget-dec12-20dov7/vllm`이다. 모델 로그 SHA-256은 `2da31115d1f5b1edcc0ddb730ccefd1764a4abcd740b994f82f9c1a192abcb04`다. 이 실행에서 모델 응답이나 위치 운영 자격을 발급하지 않았다.

같은 격리 환경에서 `TORCH_COMPILE_DISABLE=1`을 주고 재실행했다. CPU 샘플러의 Inductor 매핑 오류는 이번 로그에 없었다. 가중치는 로더 단계에서 23.35초에 읽혔고 API는 엔진 준비를 기다리다 1,500초 상한에 도달했다. 종료 직전 컨테이너는 실행 중이었으며 메모리 초과 종료는 관측되지 않았다. TLS 진입점과 추론 응답은 검증하지 못했다. 네트워크 차단과 `noexec` 제한은 유지했고 시험 컨테이너와 릴레이를 정리했다. 원문은 `local-dev-records/sova-vllm-eager-native-dec12-cZ89u6/vllm`, 로그 SHA-256은 `8098a58712969be48daaf200f635c31e76c77df41a03135c748af796ed269420`이다. [PyTorch의 컴파일 제어 설정](https://github.com/pytorch/pytorch/blob/main/torch/_dynamo/config.py)

`71f517c`에서 같은 이미지·모델과 격리를 유지하면서 `--no-async-scheduling`을 추가했다. 토크나이저와 모델 가중치 로딩에 도달했다. 가중치 로더가 기록한 시간은 15.71초다. 1,750초 상한에 도달할 때까지 내부 TCP와 TLS API가 준비되지 않아 추론 검증을 시작하지 못했다. 컨테이너와 루프백 릴레이는 정리했다. 원문은 `local-dev-records/sova-vllm-sync-scheduler-dec12-CZWp5K/vllm`, 모델 로그 SHA-256은 `4bc2075138c8eb311ddd255dac82aec23211fc1044dc67b31cf524740c49962c`다. [vLLM 0.21 제공 옵션](https://docs.vllm.ai/en/v0.21.0/cli/serve/#-async-scheduling-no-async-scheduling)
