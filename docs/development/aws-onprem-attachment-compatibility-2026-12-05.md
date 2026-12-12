# AWS 기능의 온프레미스 재현

앱과 운영자가 실제 사용하는 동작을 기준으로 이식 범위를 고정한다. 요청·응답, 데이터 보존, 권한 거부, 암호화, 감사와 복구를 각 환경에서 확인한다. 그중 필수인 기능의 증거가 빠지면 해당 환경으로의 승격을 보류한다.

| AWS에서 쓰는 기능 | 온프레미스 대응 | 기존 실측 또는 현재 검증 범위 |
| --- | --- | --- |
| RDS PostgreSQL | 온프레미스 PostgreSQL | 실제 RDS에서 데이터·시퀀스·쓰기 권한 인계와 복원 시험. Multi-AZ 장애 회복과 관리 API 동등성은 별도다. |
| S3 첨부파일 | 앱이 사용하는 S3 요청을 처리하는 호환 객체 저장소 | 아래 첨부 요청 계약을 실제 AWS S3와 로컬 Versity Gateway에 그대로 실행했다. 객체 잠금·전체 버전 이력·KMS는 별도 계약이다. |
| Secrets Manager | 등록된 Kubernetes Secret 또는 고객의 비밀 저장소 | 등록된 대상만 갱신하고 양쪽 값을 재확인하는 어댑터가 있다. AWS SDK를 직접 호출하는 앱은 목적지 조회 경로에 연결한 뒤 런타임 시험을 추가한다. |
| Cognito | Keycloak 등 대상 OIDC | 테스트 계정 이관, 목적지 로그인과 그룹, 이전 발급자 토큰 거부를 실제 시험했다. MFA·외부 연합은 별도다. |
| IAM·CloudTrail·CloudWatch | 목적지 워크로드 신원, 감사 저장소, OTel | 기능별 권한·감사·관측 증거를 따로 요구한다. 게이트웨이 HTTP 표본이나 Kubernetes RBAC만으로 전체 범위를 통과시키지 않는다. |

RDS, S3, Secrets Manager, Cognito, ECS가 함께 있는 AWS 원본을 차단한 뒤 목적지의 새 앱 세션과 데이터·객체·로그인·재기동을 검증한 참조 실행이 이미 있다. 해당 실행의 목적지는 로컬 PostgreSQL, S3 호환 저장소, kind, Keycloak이다. 이번 결과와 운영 RKE2 적용은 구분한다. [AWS 전체 탈출 실측](../contract-foundation.md#aws-전체-탈출-실측-part-v3)

## 첨부 저장소 계약

같은 Boto3 호출을 동일한 요청 규칙으로 실행한다. 각 저장소에 실행별 버킷을 만들고 앱 역할에는 등록된 접두 경로의 읽기와 쓰기만 부여한다.

- 첨부 업로드와 다운로드 후 본문·크기·타입·캐시 정책·SHA-256을 확인한다.
- 동일한 키에 다른 값을 조건부로 쓰면 HTTP 412가 나오고 기존 값이 유지된다.
- 본문과 맞지 않는 SHA-256으로 쓰면 저장소가 거부하고 기존 값이 유지된다.
- 별도 신원의 파일 읽기와 앱 신원의 미등록 경로 쓰기를 모두 거부한다.

로컬 대상은 현재 개발용 kind 안의 Versity Gateway v1.10.0이다. 선택한 첨부 동작의 실측이며, 실제 고객 RKE2의 스토리지·TLS·인증·감사 자격을 대신하지 않는다. [Amazon S3 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) · [Versity Gateway](https://github.com/versity/versitygw)

상담 앱의 AWS 설정은 기존과 같이 정확한 버킷 소유자와 KMS 키 ARN을 요구한다. 로컬 게이트웨이에서 일반 첨부 읽기는 성공했고, 같은 파일을 AWS KMS 전용 설정으로 읽으면 앱이 거부하는 것을 확인했다. 목적지에서 그 보호 수준을 보장하려면 고객 키를 사용하는 대상 저장소의 암호화·키 접근·회전 증거가 별도로 필요하다. [상담 앱 객체 어댑터](../../examples/consultation/objects.py) · [보호 수준 비교 게이트](../protection-parity.md)

AWS 첨부 클라이언트는 등록 리전의 SDK 엔드포인트를 사용한다. 공유 AWS 프로필의 사용자 지정 S3 URL은 읽기·쓰기에 채택하지 않는다. 동일한 합성 프로필로 SDK 기본 구성은 지정 URL을 선택했고 상담 앱 구성은 AWS 서울 리전의 주소를 선택했다. 이 시험은 클라이언트 설정만 비교했으며 네트워크 요청은 발생하지 않았다. [AWS SDK 엔드포인트 설정](https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html)

### 쓰기 응답이 불명확할 때의 확인

AWS S3와 온프레미스 S3 어댑터는 조건부 쓰기의 412, 정확한 `ConditionalRequestConflict` 409, 지정된 5xx 또는 응답 유실에 대해 같은 키를 한 번 읽는다. AWS의 확인 읽기는 등록된 버킷 소유자·KMS 키·본문 길이·SHA-256을 검사한다. 온프레미스에서는 암호문의 체크섬을 검사하고 현재 첨부 ID에 결속된 암호문을 OpenBao에서 복호화한다. 확인 결과가 같은 본문이면 접수를 확정하고, 다른 본문이면 충돌로 처리한다. 없거나 읽을 수 없는 파일은 미확정으로 두고 권한 거부는 확인 읽기를 시작하지 않는다. 두 어댑터는 이 처리 중 쓰기 요청을 다시 보내지 않는다. [Amazon S3 PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)

`1b50c7a`의 SDK 계약 시험 39개를 통과했다. AWS의 응답 유실·충돌·미확정 확인 읽기와 무결성 검사를 합성 응답으로 재현했다. 별도 TLS PostgreSQL·Versity·OpenBao는 실제로 실행했다. 시험 중계기가 지정한 조건부 409를 반환했을 때 같은 내용은 확인 읽기로 확정했고, 다른 내용은 거부했다. 각 시도는 쓰기 1회와 확인 읽기 1회였다. 기존 암호문 바이트, 로컬 시험 4개, 시계, DB·저장소 자원 정리를 확인했다. 원문은 `local-dev-records/sova-attachment-relay-dec12-7HhI45/readback`이며 실행 보고서 SHA-256은 `94cc4b7188b472998048db138cf741270af0a8a49d3f6043186ee7c93c4cb50f`다.

## 실행

기존 개발용 로컬 게이트웨이에 접속할 수 있는 상태에서 다음과 같이 실행한다.

```sh
eval "$(sh infra/test-env/test-env.sh env)"
PYTHONPATH=src:tests python -m pytest -q tests/integration/test_attachment_s3_compatibility.py -m s3
```

개인 AWS와 같이 비교할 때는 저장소의 기존 AWS 실측용 환경 설정을 사용한다. 한 번의 실행에서 작은 임시 버킷 한 개와 정책이 없는 임시 역할 두 개를 만든다. 버킷 정책에 첨부 접두 경로만 허용하며 시험 후 해당 버킷과 역할을 정리한다. 관련 설정은 [AWS 실측 픽스처](../../tests/aws_fixtures.py)에 있다.

## 2026-12-05 실측

동일한 첨부 요청 시험은 개인 AWS S3와 개발용 온프레미스 게이트웨이에서 모두 통과했다. 양쪽에서 같은 본문·메타데이터·체크섬을 읽었고, 덮어쓰기와 잘못된 체크섬·권한 밖의 요청은 거부됐다. 버킷 삭제 뒤 부재를 조회했고, 개인 AWS에서 이번 실행의 버킷과 역할이 각각 0개임을 독립 조회로 확인했다.

개인 AWS와 로컬을 함께 실행한 데이터 경로 시험은 2개 통과했다. 별도 로컬 실행에서 KMS 보호가 확인되지 않은 첨부 읽기의 거부를 포함해 S3 인계 시험 18개가 통과했다. 비교 시험 버킷은 각 테스트에서 삭제와 부재 조회까지 마쳤다.
