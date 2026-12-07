"""Synthetic customer support tickets for the local model qualification only."""

MULTILINGUAL_TICKETS = {
    "en": {
        "login": (
            "The sign-in page refuses my password even after I reset it.",
            "My account is locked after too many login attempts.",
            "The one-time login code never arrives on my phone.",
            "My reset link expired before I could sign in.",
            "I lost the security key I use to authenticate to my account.",
            "Switching phones left me unable to pass sign-in verification.",
        ),
        "billing": (
            "Please explain the second charge on this month's invoice.",
            "I cancelled but my card was billed again.",
            "I need a receipt for the subscription payment.",
            "The annual renewal total differs from my quote.",
            "Can you change the payment card for my next renewal?",
            "The refund has not appeared on my statement.",
        ),
        "other": (
            "Can I export the message history as a PDF?",
            "The attachment preview is blank when I open a photo.",
            "Where can I find support hours for the weekend?",
            "Please tell me how to switch the display language.",
            "The help article has a broken image.",
            "How do I turn off desktop notifications?",
        ),
    },
    "ko": {
        "login": (
            "비밀번호를 재설정했는데도 로그인 화면에서 계속 거절됩니다.",
            "로그인 실패 횟수를 초과해서 계정이 잠겼습니다.",
            "휴대전화로 로그인 인증번호가 오지 않습니다.",
            "로그인 비밀번호 재설정 링크가 만료됐어요.",
            "로그인 확인에 쓰던 보안 키를 분실했습니다.",
            "휴대전화를 바꾼 뒤 로그인 2단계 인증을 통과하지 못합니다.",
        ),
        "billing": (
            "이번 달 청구서에 결제 항목이 두 번 들어갔습니다.",
            "이미 구독을 해지했는데 카드 결제가 됐어요.",
            "구독 결제 영수증을 받을 수 있을까요?",
            "연간 갱신 청구 금액이 견적과 달라요.",
            "다음 갱신에 사용할 결제 카드를 변경하고 싶습니다.",
            "환불이 아직 카드 명세서에 표시되지 않습니다.",
        ),
        "other": (
            "대화 내역을 PDF로 내려받는 방법이 있나요?",
            "사진 첨부 미리보기가 빈 화면으로 표시됩니다.",
            "주말 상담 가능 시간을 알고 싶습니다.",
            "화면 표시 언어를 바꾸는 방법을 알려 주세요.",
            "도움말 문서 안에 그림이 깨져 있어요.",
            "데스크톱 알림을 끄고 싶습니다.",
        ),
    },
    "ja": {
        "login": (
            "パスワードを再設定してもログインできません。",
            "ログインに何度も失敗してアカウントがロックされました。",
            "ログイン用のワンタイムコードが携帯電話に届きません。",
            "ログインパスワードの再設定リンクの期限が切れました。",
            "ログイン認証に使うセキュリティキーを紛失しました。",
            "機種変更後、ログイン時の二段階認証を通過できません。",
        ),
        "billing": (
            "今月の請求書に同じ料金が二重に記載されています。",
            "解約したのにカードに請求が来ました。",
            "サブスクリプションの領収書を発行してほしいです。",
            "年間更新の請求額が見積もりと違います。",
            "次回更新の支払いに使うカードを変更したいです。",
            "返金がカードの利用明細にまだ反映されていません。",
        ),
        "other": (
            "メッセージ履歴をPDFで保存できますか。",
            "写真を開くと添付ファイルのプレビューが真っ白です。",
            "週末の電話サポートの受付時間を教えてください。",
            "画面の表示言語を変更する方法を教えてください。",
            "ヘルプ記事にある画像が表示されません。",
            "デスクトップ通知をオフにしたいです。",
        ),
    },
}
