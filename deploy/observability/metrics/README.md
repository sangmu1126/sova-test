# Prometheus OTLP 시험 구성

이 구성은 Sova Collector가 정제한 표본 지표를 별도 저장하고, 저장소를 재시작한 뒤 같은 시점의 양쪽 표본을 읽는 단일 테넌트 시험용이다. 감사 이벤트는 기존 PostgreSQL 수신 경로로 계속 전송한다.

## 이미지 재현

- Prometheus 3.16.0 소스 `e2e28adeee2c5883d000fc82aca6008cfbf7e96d`.
- Go 1.27.4와 모듈 `golang.org/x/net@v0.62.0`, `golang.org/x/crypto@v0.58.1-0.20261009181718-2f1f834330b2`를 사용한다.
- 고정 소스에서 Go 모듈 체크섬을 검증하고 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -tags netgo,remove_all_sd -o prometheus ./cmd/prometheus`로 빌드한다. 공식 배포판의 서비스 디스커버리와 웹 UI는 이 용도에서 사용하지 않는다.
- 승인된 바이너리와 원본 라이선스 파일만 이 Dockerfile에 전달한다. 실행 전에 아키텍처, 바이너리 및 이미지 식별자, 이미지 취약점 검사 기준일을 기록한다. 실제 운영 승인에는 배포 레지스트리와 서명 검증이 추가로 필요하다.

## 자격 시험

전용 Collector 및 Prometheus 이미지 ID와 격리 PostgreSQL 이미지를 `tests/qualification_postgres.py --suite telemetry`에 전달한다. `SOVA_TEST_PROMETHEUS_IMAGE`가 설정된 시험은 두 환경의 `/health` 표본을 보내고, 저장소를 재시작한 뒤 재시작 전 조회 시각을 다시 사용한다. Sova 이벤트 DB는 별도 연결로 확인한다. 준비 확인도 허용된 검증자 인증서를 사용한다.

기본 `web.yml`은 조회·수집 신원을 같은 테넌트의 시험 경계에 둔다. 권한을 분리하는 구성에서는 아래 프록시 설정을 사용한다.

[Prometheus 빌드 태그](https://github.com/prometheus/prometheus/blob/e2e28adeee2c5883d000fc82aca6008cfbf7e96d/README.md) · [Prometheus OTLP 안내](https://prometheus.io/docs/guides/opentelemetry/) · [Prometheus HTTPS 구성](https://prometheus.io/docs/prometheus/latest/configuration/https/)

## 등록 워크로드 경보

쿼리와 경보는 같은 테넌트·서비스·환경·자원·배포 지문에 묶인다. 운영 등록에서 현재 배포만 선택하고 최대 30일의 만료를 정한다. 비공개 입력 예시는 아래와 같다.

```json
{
  "version": 1,
  "tenant_id": "example",
  "bindings": [
    {
      "application_id": "orders",
      "environment_id": "source",
      "resource_id": "gateway",
      "deployment_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "valid_until": "<운영자가 정한 미래 ISO-8601 시각>"
    }
  ]
}
```

1. 정의가 들어 있는 비공개 파일로 `python -m sova.service.prometheus_alert_rules --registration <파일> --output <새 파일>`을 실행한다. 생성 파일을 `/rules/workload-health.json`에 읽기 전용으로 배포한다.
2. `prometheus-alerting.yml`의 `rule_files`와 `alerting` 블록을 Prometheus 구성에 추가한다. Alertmanager의 서버 인증서와 Prometheus 송신용 인증서를 서로 구분한다.
3. 전용 Alertmanager에 `alertmanager.yml`과 `alertmanager-web.yml`을 적용한다. `/secrets/workload-alert-webhook-url`에는 운영자가 승인한 단일 HTTPS 수신 주소를 등록한다. 웹훅에서는 Alertmanager 송신 인증서의 허용된 신원을 검사한다. 한 인스턴스에는 같은 운영 담당 조직의 테넌트만 둔다. 테넌트가 서로 다른 담당 조직에 속하면 분리 배포와 방화벽으로 전송 영역을 분리한다.
4. 운영 환경에서 수신 지연과 실패, 재시도, 해제 전달을 확인하고 온콜 정책에 등록한다. 관측 저장소 및 경보 전달 경로를 배포한 뒤 경보가 사라졌을 때 평가기와 지표 스트림의 상태를 함께 확인한다.

최근 2분 동안 등록 `/health`의 5xx 누적 지표가 증가했거나 스트림의 모든 표본이 사라지면 각각 평가한다. 상담 앱은 등록에 `attachment_errors: true`를 추가하고 Collector에 첨부 경로 템플릿을 허용할 수 있다. 일반 상태 확인이 정상일 때도 첨부 요청 HTTP 5xx 경보가 별도로 나타난다. 이 경보에는 요청 경로의 실제 값이나 파일 식별자가 포함되지 않는다. 표본이 적으면 현재 서비스 오류율을 결정할 수 없으며, 경보가 없다는 화면도 업무 정상 판정과 별개다. 만료된 등록은 새 경보를 만들지 않는다. 콘솔은 현행 평가 표본을 함께 확인한 범위에서만 현재 경보를 보여 주며, 이 화면은 사람에게 전달된 알림의 영수증이나 변화 실행 권한을 제공하지 않는다.

[Prometheus 경보 규칙](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/) · [Alertmanager HTTPS 및 웹훅](https://prometheus.io/docs/alerting/latest/configuration/) · [Alertmanager 0.35.1](https://github.com/prometheus/alertmanager/releases/tag/v0.35.1)

## 수집·조회 리스너 분리

- Prometheus는 프록시와 같은 Pod 또는 전용 컨테이너 네트워크 네임스페이스에서 `--web.listen-address=127.0.0.1:9090`으로 실행한다. 이 구성에서는 `--web.config.file`을 HAProxy 리스너의 TLS 설정으로 대체한다. 9090을 Service·호스트 포트로 게시하지 않으며 Prometheus 관리 API와 lifecycle API를 비활성화한다.
- `haproxy.cfg`를 읽기 전용으로 배포한다. 9443은 수집기 전용 발급자(`/tls/collector-ca.pem`)의 인증서를 요구하고 `POST /api/v1/otlp/v1/metrics`의 protobuf만 전달한다. 수집기의 OTLP HTTPS 주소를 이 리스너에 등록한다.
- 9444는 조회 전용 발급자(`/tls/observer-ca.pem`)의 인증서를 요구하고 두 GET 경로(`/api/v1/query`, `/-/ready`)만 허용한다. Sova 운영 읽기 모델의 `metrics_backend.origin`은 이 리스너를 가리킨다. 조회 자격은 서버의 운영 읽기 모델에만 주고 앱 사용자 권한은 기존 범위 결속 API에서 검사한다.
- 각 리스너의 서버 인증서·개인 키 묶음을 설정의 PEM 위치에 제공한다. 발급자를 역할 간 공유하지 않고 인증서의 SAN은 호출자가 사용하는 고정 HTTPS 이름에 결속한다. 노드·네임스페이스 경계와 서버 자격 관리는 배포자가 검증한다. 서로 신뢰하지 않는 고객은 별도 Prometheus와 네트워크 정책을 사용한다.

전용 실제 컨테이너 시험으로 역할 간 인증서 교환과 같은 리스너에서 금지된 읽기·쓰기·관리 요청, 다른 컨테이너의 backend 직접 요청을 차단했다. 허용된 수집과 조회는 계속 동작했다. Alertmanager는 최초 503 뒤 같은 경보를 재전송했고 해제도 전달했다. `local-dev-records/sova-alerting-20261207/trial-role-b`에 원본과 자원 정리 기록이 있다. 운영 발급자 회전·폐기·장애 복구와 여러 고객 부하는 별도 인수다. [HAProxy TLS·요청 ACL](https://docs.haproxy.org/3.0/configuration.html)
