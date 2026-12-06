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
