# 목적지 기능 재현 · AWS → Google Cloud

SoftBank 본선 테마 3의 첫 경로로, AWS Secrets Manager를 사용하던 앱이 GCP Secret Manager에서도 필요한 접근 범위와 시크릿 회전 동작을 유지하는지 검사한다.

## 공통 검사 기준

| 검사 | AWS 출발지 | GCP 목적지 |
| --- | --- | --- |
| 앱용 신원으로 현재 시험값 읽기 | 15분 STS 세션으로 해당 시크릿의 현재 버전 읽기 | 15분 OAuth 토큰으로 해당 시크릿만 읽기 |
| 별도 시크릿 접근 거부 | 관리자가 존재와 값을 확인한 대조용 시크릿을 앱 세션으로 읽으면 거부되는지 확인 | 같은 조건으로 별도 시크릿의 읽기 거부 확인 |
| 회전 후 읽기 | 관리자 회전 직후 앱 세션이 새 값을 읽는지 확인 | AWS에서 새로 읽어 온 값을 새 버전으로 추가한 뒤 앱 토큰으로 확인 |
| 이전 버전 접근 거부 | 관리자가 이전 값을 확인한 뒤 앱 세션에서 이전 단계와 직접 버전 ID를 각각 조회 | 앱 토큰으로 이전 버전을 먼저 읽을 수 있음을 확인하고, 네이티브 버전 비활성화가 반영된 뒤 같은 토큰이 거부되는지 확인 |

출발지는 STS 세션 정책으로 읽을 수 있는 버전을 제한한다. 목적지는 다른 시크릿에 접근할 권한을 주지 않고, 자체 버전 관리 기능으로 이전 버전의 읽기를 막는다. 시험 데이터는 메모리 안에서만 복사하고 값, 토큰, 계정·프로젝트 식별자, 자원 주소는 결과 파일에 기록하지 않는다. [AWS STS GetFederationToken](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetFederationToken.html) · [AWS Secrets Manager 권한 조건](https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html) · [Google Cloud 단기 토큰 API](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken) · [Google Cloud 버전 비활성화](https://docs.cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets.versions/disable)

## 재실행과 조회

개인 AWS 기본 프로필과 이전 개인 AWS↔GCP 시험의 비공개 결과 파일을 사용한다. 시작 전에 AWS 계정, IAM 사용자 유형, GCP 프로젝트와 미사용 시험 이름을 대조한다. 각 클라우드의 시험 시크릿 두 개와 GCP 임시 서비스 계정 하나를 실행별로 만든다. 시크릿 읽기 권한은 한 시크릿에만 연결한다. 호출자의 토큰 발급 권한이 필요하면 이번 실행의 서비스 계정 한 곳에서만 부여한다. 권한 결속과 시크릿을 정리한 뒤 각 API에서 부재를 다시 확인한다. 중단된 실행은 같은 파일 경로와 앱·테넌트로 `--cleanup-only`를 사용한다.

```sh
PYTHONPATH=src python infra/personal-journey/qualify_destination_secrets.py \
  --project-source /private/path/previous-personal-run.json \
  --tenant personal --application orders \
  --output /private/path/managed-secrets.json
```

콘솔의 **실측·비용 → 목적지 기능 재현**에 표시하려면 운영자의 비공개 읽기 모델 파일에서 해당 앱에 다음 항목을 추가한다. 파일 전체를 서버의 `SOVA_OPERATIONAL_READ_MODELS_FILE` 환경변수로 지정한다.

```json
{
  "version": 1,
  "applications": [{
    "tenant_id": "personal",
    "application_id": "orders",
    "health": null,
    "cost": null,
    "destination_capabilities": {
      "file": "/private/path/managed-secrets.json",
      "run_id": "parity-010203040506"
    }
  }]
}
```

`run_id`는 실제 수집 파일의 값으로 설정한다. 같은 앱의 기존 HTTP·비용 등록은 유지할 수 있다. 결과는 해당 테넌트와 등록된 앱의 감사 조회 권한으로 읽는다. 앱, 실행 ID, 결과 목록이 다르거나 증거를 읽을 수 없으면 미확인으로 표시한다. 한 시간이 지나면 과거 기록으로 표시한다.

이 시험 기록은 [전환 전 최소 보호 프로필](../protection-parity.md)의 별도 서명·승인 경로에 제출하지 않는다. 운영 런타임의 실제 신원 위임, 사용자 데이터 레지던시, 감사 전달, 백업 복원, 온프레미스 연결, 동일 앱의 운영 관측 동등성은 각각 별도 증거가 필요하다.

## 2026-12-04 검증

개인 AWS·GCP에서 네 검사씩 총 8개를 확인했다. GCP에서는 이전 버전이 앱용 토큰으로 읽히는 상태를 먼저 확인하고 비활성화한 뒤 요청이 거부되는 것을 확인했다. 통과한 실행에서 임시 시크릿 4개와 서비스 계정 1개의 삭제를 조회로 검증했다. 컴퓨팅 자원은 생성하지 않았다.

실제 수집 파일을 로컬 FastAPI에 등록해 앱의 감사 조회 요청은 200, 다른 테넌트와 조회 역할 없는 요청은 403, 등록되지 않은 앱 요청은 404임을 확인했다. 콘솔 렌더링 시험에서 미검증 항목과 과거 결과, 증거의 전환 권한 부재를 확인했다. 관련 Python 시험 88개와 콘솔 시험 89개가 통과했다.

시크릿 회전 시험은 시크릿 저장소의 값 변경과 버전별 읽기만 다룬다. DB 비밀번호 자체의 발급·회수와 기존 업무 연결 종료는 별도 운영 시험이 필요하다.

커밋된 실행기로 재현하던 중 GCP 요청이 시간 초과됐다. 이 실행은 GCP 통과로 계산하지 않았다. 이어 AWS 삭제 응답 연결이 끊긴 시크릿은 실행 태그와 전체 ARN을 대조하고 제한 횟수로 재시도했다. 그 실행에 사용한 두 공급자의 임시 자원이 모두 사라졌음을 별도로 확인했다. [AWS DeleteSecret API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html)
