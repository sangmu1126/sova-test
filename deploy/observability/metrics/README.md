# Prometheus OTLP 시험 구성

이 구성은 Sova Collector가 정제한 표본 지표를 별도 저장하고, 저장소를 재시작한 뒤 같은 시점의 양쪽 표본을 읽는 단일 테넌트 시험용이다. 감사 이벤트는 기존 PostgreSQL 수신 경로로 계속 전송한다.

## 이미지 재현

- Prometheus 3.16.0 소스 `e2e28adeee2c5883d000fc82aca6008cfbf7e96d`.
- Go 1.27.4와 모듈 `golang.org/x/net@v0.62.0`, `golang.org/x/crypto@v0.58.1-0.20261009181718-2f1f834330b2`를 사용한다.
- 고정 소스에서 Go 모듈 체크섬을 검증하고 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -tags netgo,remove_all_sd -o prometheus ./cmd/prometheus`로 빌드한다. 공식 배포판의 서비스 디스커버리와 웹 UI는 이 용도에서 사용하지 않는다.
- 승인된 바이너리와 원본 라이선스 파일만 이 Dockerfile에 전달한다. 실행 전에 아키텍처, 바이너리 및 이미지 식별자, 이미지 취약점 검사 기준일을 기록한다. 실제 운영 승인에는 배포 레지스트리와 서명 검증이 추가로 필요하다.

## 자격 시험

전용 Collector 및 Prometheus 이미지 ID와 격리 PostgreSQL 이미지를 `tests/qualification_postgres.py --suite telemetry`에 전달한다. `SOVA_TEST_PROMETHEUS_IMAGE`가 설정된 시험은 두 환경의 `/health` 표본을 보내고, 저장소를 재시작한 뒤 재시작 전 조회 시각을 다시 사용한다. Sova 이벤트 DB는 별도 연결로 확인한다. 준비 확인도 허용된 검증자 인증서를 사용한다.

Prometheus는 전용 CA와 SAN 허용 목록으로 TLS를 제한한다. 이 시험 구성은 두 인증 주체를 동일한 테넌트 운영 경계에 둔다. 이 포트를 다른 테넌트, 일반 사용자, 운영자 공용망에 직접 게시하지 않는다. 운영 배포에서 지표 전송 역할과 조회 역할을 나누려면 별도 리스너 및 인증 정책이 필요하다. 장기 보존, 수평 확장, 경보 전송 및 장애 복구는 운영 인수에서 검증한다.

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

최근 2분 동안 등록 `/health`의 5xx 누적 지표가 증가했거나 스트림의 모든 표본이 사라지면 각각 평가한다. 표본이 적으면 현재 서비스 오류율을 결정할 수 없으며, 경보가 없다는 화면도 업무 정상 판정과 별개다. 만료된 등록은 새 경보를 만들지 않는다. 콘솔은 현행 평가 표본을 함께 확인한 범위에서만 현재 경보를 보여 주며, 이 화면은 사람에게 전달된 알림의 영수증이나 변화 실행 권한을 제공하지 않는다.

[Prometheus 경보 규칙](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/) · [Alertmanager HTTPS 및 웹훅](https://prometheus.io/docs/alerting/latest/configuration/) · [Alertmanager 0.35.1](https://github.com/prometheus/alertmanager/releases/tag/v0.35.1)
