# 개인 Sova AWS 삭제와 암호화 백업 복원

적용 범위는 개인 AWS 계정 `265233844540`의 Sova 전용 자원이다. 로컬 VM `sova-rke2-target`, 소스코드, Git 저장소, 암호화 복원 백업은 보존한다. Sky·팀·다른 프로젝트의 자원은 삭제하지 않는다.

## 현재 상태

2026-12-03 구현·검증 진행 기록이다. **코드 구현이나 로컬 시험 통과를 AWS 복원 성공으로 취급하지 않는다.** 최종 실제 결과는 같은 날짜의 개발 기록과 증거 JSON에 기록한다. 원본 삭제 명령은 전체 암호화 백업, 별도 AWS 환경의 디스크·DB·실제 TLS HTTP·파일·이미지·Secret 복원 증거가 모두 있어야 실행할 수 있다.

## 보존 방식

직접 암호화 형식을 만들지 않고 공식 Restic 0.20.0의 저장소 형식 2를 사용한다. 사용한 macOS arm64 실행 파일의 SHA-256은 `9263cc41641f056b32a09ac133974bed8359d3310d2f42f9e9e46b19760d80bf`다. 공식 배포 파일과 체크섬을 내려받아 대조했다. GPG 서명으로 별도 신뢰 경로를 검증한 것은 아니다.

| 항목 | 보존 내용 | 복원 검증 |
| --- | --- | --- |
| EC2 root 디스크 | 정지 상태의 암호화 EBS를 표준 raw disk 스트림으로 로컬 Restic에 암호화 저장 | AWS 블록 SHA-256 → 로컬 전체 해시 → 신규 암호화 스냅샷 업로드 → AWS 전체 블록 재조회 해시 |
| 앱·DB | 디스크의 컨테이너 런타임·이미지·DB·권한·설정·키 | 별도 인스턴스의 DB system ID·행 수, 새 한정 기간 인증서로 실제 HTTPS 응답·실행 digest 확인 |
| S3 | 모든 객체 버전과 삭제 마커·메타데이터 | 별도 버킷에 복원 후 원문 해시·크기 비교. 새로운 S3 VersionId를 기록 |
| ECR | manifest·config·layer 원문과 태그 | 별도 저장소로 업로드 후 이미지 digest 대조 |
| Secret | 현재·과거 버전 원문과 참조 메타데이터 | 별도 Secret의 복원값 대조. 원문은 출력하지 않음 |
| 이전 시험 기록 | 감사 객체 411건, probe Secret 2개, IAM·태스크·보안 그룹 정의 | 암호화 tar의 개별 해시와 별도 클라우드의 감사 객체·Secret 대조 |
| 로컬 복구 입력 | 기존 PKI·입력 세대·프록시 산출물·기존 Terraform state·Git bundle | Restic 전체 읽기 검사 및 정확한 snapshot 참조 |

원본 데이터를 AWS 밖으로 내리는 작업과 임시 스냅샷·복원 시험에는 일시적인 API·전송·저장·컴퓨트 비용이 생길 수 있다. AWS 스냅샷만 남기는 것을 비용 없는 보관으로 취급하지 않는다.

## 명령

저장소 루트에서 실행한다. 기본 백업 위치는 이 워크스페이스의 비공개 `local-dev-records/sova-cold-archive-20261203/`다. `--archive`로 검증된 백업 폴더를 지정할 수 있다.

```bash
bin/sova-cold plan
bin/sova-cold status
bin/sova-cold backup
bin/sova-cold verify
bin/sova-cold trial
bin/sova-cold delete
bin/sova-cold cleanup-trial
```

삭제 이후 다시 사용할 때:

```bash
# AWS 재생성과 검증 후 정지 상태로 보존
bin/sova-cold restore

# AWS 재생성과 기존 AWS→VM 데이터 경로의 한정 기간 기동을 연속 실행
bin/sova-cold up --hours 2

# 다시 정지. 저장소는 보존되므로 저장 비용이 남는다.
bin/sova-env down
```

복원 도중 결과를 잃은 변경은 자동으로 재실행하지 않는다. `IN_FLIGHT` 기록이 남으면 실제 AWS 자원과 대조해 해당 변경의 결과부터 확인해야 한다. 이 도구는 운영자용 유지보수 도구이며 제품 승인·보안 PASS·마이그레이션 완료를 발행하지 않는다.

이 아카이브의 삭제 증거는 이번 원본 자원에만 해당한다. 이후 재생성한 환경까지 다시 삭제하려면 새 원본 범위와 백업을 준비해야 한다. 이전 삭제 완료 기록으로 새 환경을 삭제했거나 비용이 없다고 표시하지 않는다.

## 삭제와 재생성의 차이

- 이번 계정의 VPC 생성 한도 때문에 복원 시험은 기존 Sova VPC·서브넷을 참조하고 별도 보안 그룹·인스턴스·디스크·저장소를 사용한다. 기존 VPC 설정이나 원본 앱은 변경하지 않는다. 시험 자원을 먼저 정리해야 원본 VPC를 삭제할 수 있다. 삭제 이후의 복원은 새 VPC를 생성하는 경로이며, 이번 데이터 복원 시험과 새 VPC 생성 경로의 실검증을 구분한다.
- 원본 EC2·EBS·S3·ECR·Sova 전용 네트워크·역할을 정리한다. S3는 과거 버전도 제거한다. 감사 보존 잠금 우회 옵션은 사용하지 않는다.
- Secret은 즉시 영구 삭제하지 않고 **30일 복구 기간으로 삭제 예약**한다. 이 기간에는 사용할 수 없으며 AWS 안내상 보관 요금이 부과되지 않는다. 이전 Secret의 복구 기간과 독립적으로 백업에서 새 이름의 Secret을 만든다.
- 복원 시 EC2·VPC·볼륨·IP·S3 버전 ID 등이 달라진다. 버킷·이미지 저장소·Secret에는 복원 작업별 새 이름을 사용하므로 삭제한 전역 버킷 이름을 다시 확보해야 한다는 전제가 없다. 원래 식별자를 복원했다고 주장하지 않는다. 검증한 새 source와 버킷·Secret은 비공개 `source-binding.json` 및 해시로 결속한 복원 기록을 통해 기존 기동 도구에 연결한다.
- 기존 Terraform state는 역사적 백업이다. 새 자원을 원래 state에 자동으로 덮어쓰지 않는다. 이 복원 경로의 변경 기록이 정본이며, 이후 Terraform을 쓰려면 새 자원을 import하고 plan을 검토해야 한다.
- 과거의 폐기된 probe 태스크·역할·보안 그룹은 정의와 데이터를 보존한다. 기본 앱 복원만으로 과거 시험을 다시 실행하거나 Sky 공용 VPC의 접근 권한을 다시 열지 않는다.

## 백업과 키

`repository/`는 암호화 저장소이고 `recovery-password.txt`는 그 저장소를 여는 비공개 키 파일이다. 키는 Git·채팅·공개 증거에 넣지 않는다. 키 없이 저장소만 남기면 복구할 수 없다.

현재 백업은 이 Mac에 있다. **외장 저장소나 다른 장치의 두 번째 사본은 자동 생성하지 않았다.** 다른 매체로 보관할 때 저장소와 복구 키는 분리해 보관하고, 복사한 저장소에서도 `restic check --read-data`를 수행해야 한다. 이 Mac 전체가 사라져도 복구할 수 있는 오프사이트 DR을 검증한 것으로 취급하지 않는다.

## 제외한 범위

로컬 VM 삭제·LUKS 포맷·다른 세션의 Docker/kind 종료·실제 모델 호출·팀 자원 변경은 수행하지 않는다. 이 복원은 개인 고정 시험앱과 DB의 AWS source를 대상으로 한다. 전체 플랫폼 API·IdP·워커·콘솔의 운영 배포, 기업 DR 자격, 일반 고객 앱의 자동 이전은 별도 검증이다.

## 공식 근거

- [Restic 백업](https://restic.readthedocs.io/en/stable/040_backup.html) · [Restic 복원](https://restic.readthedocs.io/en/stable/050_restore.html)
- [AWS EBS direct API 체크섬](https://docs.aws.amazon.com/ebs/latest/userguide/ebsapis-using-checksums.html)
- [AWS Secret 삭제 예약과 비용](https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_delete-secret.html)
- [S3 버전 삭제와 보관 비용](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjectVersions.html)
