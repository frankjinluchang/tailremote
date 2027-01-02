import Foundation

extension AppLanguage {
    // Newline-delimited UTF-8 localization tables (one key list and one value block per language).
    static let strings: [String: [String: String]] = {
        let keys = rawKeys.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var result: [String: [String: String]] = [:]
        result.reserveCapacity(rawTables.count)
        for (code, block) in rawTables {
            let values = block.split(separator: "\n", omittingEmptySubsequences: false)
            var table: [String: String] = [:]
            table.reserveCapacity(keys.count + (code == "en" ? englishOnlyStrings.count : 0))
            for (key, value) in zip(keys, values) {
                table[key] = String(value)
            }
            if code == "en" {
                for (key, value) in englishOnlyStrings {
                    table[key] = value
                }
            }
            for (key, value) in zip(pairKeys, pairStrings[code] ?? []) { table[key] = value }
            result[code] = table
        }
        return result
    }()

    // English-only technical/backend errors (AppLanguage.t falls back to "en" automatically).
    private static let englishOnlyStrings: [String: String] = [
        "direct.noInterface": "No active network connection",
        "devices.errorTitle": "Could not load devices",
        "update.checkFailedTitle": "Update check failed",
        "alert.openFailed": "Could not open {name}",
        "alert.checkTailscale": "Check that both devices are connected to Tailscale.",
        "alert.launchAtLoginFailed": "Could not update Launch at Login",
        "alert.remoteUnlockFailed": "Could not update Remote Unlock",
        "alert.launchAtLoginSummary": "macOS could not update the login item for TailRemote.",
        "alert.remoteUnlockSummary": "macOS could not update the Remote Unlock background service.",
        "alert.loginItemRequiresApproval": "Enable TailRemote under Allow in the Background (or Background App Activity) in System Settings → General → Login Items & Extensions, then try again.",
        "ai.directFailed": "Direct network couldn’t start on this port.",
        "ai.tailscaleFailed": "Tailscale connection hit an unexpected issue.",
        "tailscale.tunRequired": "Tailscale requires TUN mode (userspace unsupported).",
        "ai.updateFailed": "Couldn’t complete the update.",
    ]

    private static let rawKeys = """
    menu.local
    menu.connected
    menu.looking
    menu.noPeers
    menu.controlling
    menu.unavailable
    menu.open
    menu.connectTailscale
    menu.checkUpdates
    menu.updateAvailable
    menu.quit
    menu.trayQuit
    status.connected
    status.ready
    status.setupNeeded
    status.offline
    perm.title
    perm.screenName
    perm.screenDesc
    perm.accessibilityName
    perm.accessibilityDesc
    perm.grant
    perm.granted
    share.title
    share.scanOrCopy
    share.connecting
    share.copied
    share.copyLink
    tailscale.httpsRequired
    tailscale.openConsole
    tailscale.getTailscale
    tailscale.notInstalled
    direct.title
    direct.active
    direct.inactive
    direct.portTooltip
    direct.portTitle
    direct.portApply
    direct.portHint
    direct.portInvalid
    devices.title
    devices.looking
    devices.emptyTitle
    devices.emptySub
    devices.controlling
    devices.online
    devices.offline
    devices.connect
    devices.connected
    devices.show
    footer.remoteUnlock
    footer.remoteUnlockHelp
    footer.launchAtLogin
    update.downloading
    update.verifying
    update.installing
    update.upToDateTitle
    update.upToDateBody
    update.ok
    update.availableTitle
    update.viewRelease
    update.now
    update.later
    ai.copy
    ai.copied
    devices.wake
    devices.waking
    devices.wakeNoRelay
    devices.wakeFailed
    time.justNow
    time.minAgo
    time.hourAgo
    time.dayAgo
    firewall.tailscale
    firewall.direct
    access.title
    access.pendingTitle
    access.devicesTitle
    access.noPending
    access.noDevices
    access.loading
    access.approve
    access.deny
    access.revoke
    access.unattended
    access.sessions
    access.pendingMeta
    access.deviceMeta
    access.unknownDevice
    access.unknownIP
    access.codeA11y
    access.deviceLimit
    access.deniedTitle
    access.noDenied
    access.deniedInfo
    access.deniedRemove
    access.deniedTransportServe
    access.deniedTransportDirect
    """

    private static let rawTables: [(String, String)] = [
        ("en", """
        TailRemote · Local
        TailRemote · {count} connected
        Looking for desktops…
        No other desktops online
        {name} · Controlling this Mac
        {name} · Unavailable
        Show Window
        Connect to Tailscale
        Check for Updates…
        Update Available (v{version})…
        Quit TailRemote
        Quit
        {count} connected
        Ready
        Setup needed
        Offline
        macOS permissions needed
        Screen Recording
        View this Mac’s screen
        Accessibility
        Control mouse and keyboard
        Grant
        Granted
        Share This Mac
        Scan with your phone, or copy the link
        Connecting to Tailscale…
        Copied
        Copy Link
        Enable HTTPS Certificates in Tailscale Admin
        Open Console
        Get Tailscale
        Tailscale isn’t installed.
        Direct Network
        All interfaces active · choose an address to share
        Also allow Wi-Fi, EasyTier, NetBird, or WireGuard
        Click to change port
        Direct Network Port
        Apply
        1024-65535 (excluding 7443 and 17581)
        Enter a port between 1024 and 65535 (not 7443 or 17581).
        My Devices
        Looking for your other devices…
        No other devices yet
        Open TailRemote on another computer to connect in one click, or scan the QR code above from your phone.
        Controlling this Mac
        Online
        Offline
        Connect
        Connected
        Show
        Remote unlock
        Allow typing your password remotely on the macOS Lock Screen
        Launch at login
        Downloading v{version}… {pct}%
        Verifying update…
        Installing & restarting…
        You’re up to date
        TailRemote {version} is currently the newest version available.
        OK
        Update Available (v{version})
        View Release
        Update Now
        Later
        Copy for AI
        Copied · Paste to AI
        Wake
        Waking up…
        No LAN relay
        Wake failed
        just now
        {n}m ago
        {n}h ago
        {n}d ago
        Firewall: allow inbound TCP 7443 and UDP 1024–65535 from your tailnet, or trust the Tailscale interface (tailscale0 on Linux).
        Firewall: allow inbound TCP 7444 (Direct port, or your custom port if changed) and UDP 1024–65535 (media) in the host firewall.
        Access
        Pending requests
        Approved devices
        No pending requests
        No approved devices
        Loading…
        Approve
        Deny
        Revoke
        Unattended
        {count} active session(s)
        {ip} · requested {time}
        {ip} · {sessions} · last seen {time}
        Unknown device
        unknown IP
        Pairing code {code}
        Device limit reached. Revoke a device first.
        Blocked sources
        No blocked sources
        These sources were denied and are stored on disk until removed. Removing one only unblocks it so it can request access again; it does not approve it.
        Remove
        Serve
        Direct
        """),
        ("zh-Hans", """
        TailRemote · 仅本地
        TailRemote · {count} 个连接
        正在查找设备…
        暂无其他在线设备
        {name} · 正在控制此 Mac
        {name} · 不可用
        显示窗口
        连接 Tailscale
        检查更新…
        发现新版本 (v{version})…
        退出 TailRemote
        退出
        {count} 个连接
        就绪
        待授权
        离线
        需要 macOS 权限
        屏幕录制
        查看此 Mac 的屏幕画面
        辅助功能
        远程控制鼠标与键盘
        去授权
        已授权
        共享此 Mac
        用手机扫码，或复制链接
        正在连接 Tailscale…
        已复制
        复制链接
        请在 Tailscale 控制台开启 HTTPS 证书
        打开控制台
        获取 Tailscale
        尚未安装 Tailscale。
        直连网络
        所有网络已就绪 · 选择要共享的地址
        同时支持 Wi-Fi、EasyTier、NetBird 或 WireGuard
        点击修改端口
        直连网络端口
        应用
        1024-65535（不含 7443 与 17581）
        请输入 1024 至 65535 之间的端口（不能为 7443 或 17581）。
        我的设备
        正在查找其他设备…
        暂无其他设备
        在另一台电脑打开 TailRemote 即可一键连接，或用手机扫描上方二维码。
        正在控制此 Mac
        在线
        离线
        连接
        已连接
        切换
        远程解锁
        允许在 macOS 锁屏界面远程输入密码
        开机自启
        正在下载 v{version}… {pct}%
        正在校验安装包…
        正在安装并重启…
        已是最新版本
        TailRemote {version} 已是当前最新版本。
        好
        发现新版本 (v{version})
        查看发布页
        立即更新
        稍后
        复制给 AI 排错
        已复制 · 粘贴给 AI
        唤醒
        正在唤醒…
        无局域网中继
        唤醒失败
        刚刚
        {n} 分钟前
        {n} 小时前
        {n} 天前
        防火墙：允许来自你的 tailnet 的入站 TCP 7443 和 UDP 1024–65535，或信任 Tailscale 接口（Linux 上为 tailscale0）。
        防火墙：在主机防火墙中允许入站 TCP 7444（直连网络端口；若已修改则为自定义端口）和 UDP 1024–65535（媒体）。
        访问
        待处理请求
        已批准设备
        暂无待处理请求
        暂无已批准设备
        正在加载…
        批准
        拒绝
        撤销
        无人值守
        {count} 个活跃会话
        {ip} · 请求时间 {time}
        {ip} · {sessions} · 上次活跃 {time}
        未知设备
        未知 IP
        配对码 {code}
        已达到设备数量上限。请先撤销一台设备。
        已阻止的来源
        暂无已阻止的来源
        这些来源已被阻止，并会存储在磁盘上直到被移除。移除一项只会解除阻止，让它能够再次请求访问；这并不代表批准它。
        移除
        Serve
        直连
        """),
        ("zh-Hant", """
        TailRemote · 僅本機
        TailRemote · {count} 個已連線
        正在搜尋裝置…
        暫無其他線上裝置
        {name} · 正在控制此 Mac
        {name} · 無法使用
        顯示視窗
        連線至 Tailscale
        檢查更新…
        有新版本可用 (v{version})…
        結束 TailRemote
        結束
        {count} 個已連線
        就緒
        待授權
        離線
        需要 macOS 權限
        螢幕錄製
        檢視此 Mac 的螢幕畫面
        輔助使用
        遠端控制滑鼠與鍵盤
        前往授權
        已授權
        分享此 Mac
        用手機掃描 QR 碼，或複製連結
        正在連線至 Tailscale…
        已複製
        複製連結
        請在 Tailscale 管理主控台開啟 HTTPS 憑證
        開啟主控台
        取得 Tailscale
        尚未安裝 Tailscale。
        直連網路
        所有介面已啟用 · 選擇要分享的位址
        同時支援 Wi-Fi、EasyTier、NetBird 或 WireGuard
        點擊變更連接埠
        直連網路連接埠
        套用
        1024-65535（不含 7443 與 17581）
        請輸入 1024 至 65535 之間的連接埠（不可為 7443 或 17581）。
        我的裝置
        正在搜尋其他裝置…
        尚無其他裝置
        在另一台電腦開啟 TailRemote 即可一鍵連線，或用手機掃描上方 QR 碼。
        正在控制此 Mac
        線上
        離線
        連線
        已連線
        切換
        遠端解鎖
        允許在 macOS 鎖定畫面遠端輸入密碼
        登入時啟動
        正在下載 v{version}… {pct}%
        正在驗證更新…
        正在安裝並重新啟動…
        已是最新版本
        TailRemote {version} 已是目前最新版本。
        好
        有新版本可用 (v{version})
        檢視發佈頁
        立即更新
        稍後
        複製給 AI 診斷
        已複製 · 貼給 AI
        喚醒
        正在喚醒…
        無同區網中繼
        喚醒失敗
        剛剛
        {n} 分鐘前
        {n} 小時前
        {n} 天前
        防火牆：允許來自你的 tailnet 的入站 TCP 7443 與 UDP 1024–65535，或信任 Tailscale 介面（Linux 上為 tailscale0）。
        防火牆：在主機防火牆中允許入站 TCP 7444（直連網路連接埠；若已變更則為自訂連接埠）與 UDP 1024–65535（媒體）。
        存取
        待處理請求
        已核准裝置
        尚無待處理請求
        尚無已核准裝置
        正在載入…
        核准
        拒絕
        撤銷
        無人值守
        {count} 個作用中工作階段
        {ip} · 要求時間 {time}
        {ip} · {sessions} · 上次活動 {time}
        未知裝置
        未知 IP
        配對碼 {code}
        已達到裝置數量上限。請先撤銷一部裝置。
        已封鎖的來源
        尚無已封鎖的來源
        這些來源已被封鎖，並會儲存在磁碟上直到被移除。移除一項只會解除封鎖，讓它能夠再次要求存取；這並不代表核准它。
        移除
        Serve
        直連
        """),
        ("ja", """
        TailRemote · ローカル
        TailRemote · {count} 件接続中
        デバイスを検索中…
        他にオンラインのデスクトップはありません
        {name} · この Mac を操作中
        {name} · 利用不可
        ウィンドウを表示
        Tailscale に接続
        アップデートを確認…
        アップデートあり (v{version})…
        TailRemote を終了
        終了
        {count} 件接続中
        準備完了
        設定が必要
        オフライン
        macOS の権限が必要です
        画面収録
        この Mac の画面を表示
        アクセシビリティ
        マウスとキーボードを操作
        許可
        許可済み
        この Mac を共有
        スマホでスキャンするか、リンクをコピー
        Tailscale に接続中…
        コピー済み
        リンクをコピー
        Tailscale 管理画面で HTTPS 証明書を有効にしてください
        管理画面を開く
        Tailscale を入手
        Tailscale がインストールされていません。
        ダイレクト接続
        全インターフェース有効 · 共有するアドレスを選択
        Wi-Fi、EasyTier、NetBird、WireGuard にも対応
        クリックしてポートを変更
        ダイレクト接続ポート
        適用
        1024-65535（7443 と 17581 を除く）
        1024〜65535 のポートを入力してください（7443・17581 は不可）。
        マイデバイス
        他のデバイスを検索中…
        他のデバイスはありません
        別のコンピューターで TailRemote を開いてワンクリックで接続するか、スマホで上の QR コードを読み取ってください。
        この Mac を操作中
        オンライン
        オフライン
        接続
        接続済み
        表示
        リモートロック解除
        macOS のロック画面でリモートからのパスワード入力を許可
        ログイン時に起動
        v{version} をダウンロード中… {pct}%
        アップデートを検証中…
        インストールして再起動中…
        最新バージョンです
        TailRemote {version} は現在最新です。
        OK
        アップデートあり (v{version})
        リリースを表示
        今すぐアップデート
        後で
        AI 診断用にコピー
        コピー済み · AI に貼り付け
        スリープ解除
        起動中…
        LAN 中継なし
        スリープ解除に失敗
        たった今
        {n}分前
        {n}時間前
        {n}日前
        ファイアウォール：tailnet からのインバウンド TCP 7443 と UDP 1024–65535 を許可するか、Tailscale インターフェース（Linux では tailscale0）を信頼してください。
        ファイアウォール：ホストのファイアウォールでインバウンド TCP 7444（ダイレクト接続ポート、変更した場合はカスタムポート）と UDP 1024–65535（メディア）を許可してください。
        アクセス
        承認待ちのリクエスト
        承認済みデバイス
        承認待ちのリクエストはありません
        承認済みのデバイスはありません
        読み込み中…
        承認
        拒否
        取り消す
        無人
        {count} 件のアクティブセッション
        {ip} · リクエスト日時 {time}
        {ip} · {sessions} · 最終確認 {time}
        不明なデバイス
        不明な IP
        ペアリングコード {code}
        デバイス数の上限に達しました。先にデバイスを取り消してください。
        ブロックされた送信元
        ブロックされた送信元はありません
        これらの送信元は拒否され、削除されるまでディスクに保存されます。1 件を削除するとブロックが解除され、再度アクセスを要求できるようになるだけで、承認されるわけではありません。
        削除
        Serve
        ダイレクト
        """),
        ("ko", """
        TailRemote · 로컬
        TailRemote · {count}개 연결됨
        기기 검색 중…
        온라인 상태인 다른 데스크톱 없음
        {name} · 이 Mac 제어 중
        {name} · 사용 불가
        창 표시
        Tailscale 연결
        업데이트 확인…
        업데이트 가능 (v{version})…
        TailRemote 종료
        종료
        {count}개 연결됨
        준비됨
        설정 필요
        오프라인
        macOS 권한 필요
        화면 기록
        이 Mac 화면 보기
        손쉬운 사용
        마우스 및 키보드 제어
        허용
        허용됨
        이 Mac 공유
        휴대폰으로 스캔하거나 링크 복사
        Tailscale에 연결 중…
        복사됨
        링크 복사
        Tailscale 관리 콘솔에서 HTTPS 인증서를 활성화하세요
        콘솔 열기
        Tailscale 받기
        Tailscale이 설치되어 있지 않습니다.
        직접 연결
        모든 네트워크 활성 · 공유할 주소 선택
        Wi-Fi, EasyTier, NetBird, WireGuard 연결도 허용
        클릭하여 포트 변경
        직접 연결 포트
        적용
        1024-65535 (7443, 17581 제외)
        1024~65535 사이의 포트를 입력하세요 (7443, 17581 제외).
        내 기기
        다른 기기 검색 중…
        다른 기기가 아직 없습니다
        다른 컴퓨터에서 TailRemote를 열어 원클릭으로 연결하거나 위 QR 코드를 스캔하세요.
        이 Mac 제어 중
        온라인
        오프라인
        연결
        연결됨
        전환
        원격 잠금 해제
        macOS 잠금 화면에서 원격으로 암호 입력 허용
        로그인 시 실행
        v{version} 다운로드 중… {pct}%
        업데이트 검증 중…
        설치 및 재시작 중…
        최신 버전입니다
        현재 최신 버전(TailRemote {version})을 사용 중입니다.
        확인
        업데이트 가능 (v{version})
        릴리스 페이지 보기
        지금 업데이트
        나중에
        AI용으로 복사
        복사됨 · AI에 붙여넣기
        깨우기
        깨우는 중…
        동일 LAN 릴레이 없음
        깨우기 실패
        방금 전
        {n}분 전
        {n}시간 전
        {n}일 전
        방화벽: tailnet에서 인바운드 TCP 7443 및 UDP 1024–65535를 허용하거나 Tailscale 인터페이스(Linux에서는 tailscale0)를 신뢰하세요.
        방화벽: 호스트 방화벽에서 인바운드 TCP 7444(직접 연결 포트, 변경한 경우 사용자 지정 포트) 및 UDP 1024–65535(미디어)를 허용하세요.
        액세스
        대기 중인 요청
        승인된 기기
        대기 중인 요청이 없습니다
        승인된 기기가 없습니다
        불러오는 중…
        승인
        거부
        해지
        무인
        활성 세션 {count}개
        {ip} · 요청 시간 {time}
        {ip} · {sessions} · 마지막 활동 {time}
        알 수 없는 기기
        알 수 없는 IP
        페어링 코드 {code}
        기기 수 한도에 도달했습니다. 먼저 기기를 해지하세요.
        차단된 소스
        차단된 소스가 없습니다
        이 소스는 거부되었으며 삭제될 때까지 디스크에 저장됩니다. 항목을 삭제하면 차단이 해제되어 다시 접근을 요청할 수 있을 뿐, 승인되는 것은 아닙니다.
        삭제
        Serve
        직접 연결
        """),
        ("de", """
        TailRemote · Lokal
        TailRemote · {count} verbunden
        Suche nach Desktops…
        Keine weiteren Desktops online
        {name} · Steuert diesen Mac
        {name} · Nicht verfügbar
        Fenster anzeigen
        Mit Tailscale verbinden
        Nach Updates suchen…
        Update verfügbar (v{version})…
        TailRemote beenden
        Beenden
        {count} verbunden
        Bereit
        Einrichtung nötig
        Offline
        macOS-Berechtigungen erforderlich
        Bildschirmaufnahme
        Bildschirm anzeigen
        Bedienungshilfen
        Maus & Tastatur steuern
        Erlauben
        Erlaubt
        Diesen Mac teilen
        Mit dem Handy scannen oder Link kopieren
        Verbindung zu Tailscale…
        Kopiert
        Link kopieren
        HTTPS-Zertifikate in der Tailscale-Konsole aktivieren
        Konsole öffnen
        Tailscale herunterladen
        Tailscale ist nicht installiert.
        Direktnetzwerk
        Alle Schnittstellen aktiv · Adresse zum Teilen wählen
        Auch WLAN, EasyTier, NetBird oder WireGuard zulassen
        Zum Ändern des Ports klicken
        Direktnetzwerk-Port
        Übernehmen
        1024-65535 (ohne 7443 und 17581)
        Gib einen Port zwischen 1024 und 65535 ein (nicht 7443 oder 17581).
        Meine Geräte
        Suche nach anderen Geräten…
        Noch keine anderen Geräte
        Öffne TailRemote auf einem anderen Computer oder scanne oben den QR-Code.
        Steuert diesen Mac
        Online
        Offline
        Verbinden
        Verbunden
        Anzeigen
        Fernentsperrung
        Passworteingabe auf dem macOS-Sperrbildschirm erlauben
        Bei Anmeldung öffnen
        v{version} wird geladen… {pct}%
        Update wird überprüft…
        Wird installiert & neu gestartet…
        Auf dem neuesten Stand
        TailRemote {version} ist die neueste Version.
        OK
        Update verfügbar (v{version})
        Release-Seite öffnen
        Jetzt aktualisieren
        Später
        Für KI kopieren
        Kopiert · In KI einfügen
        Aufwecken
        Wird aufgeweckt…
        Kein LAN-Relay
        Aufwecken fehlgeschlagen
        gerade eben
        vor {n} Min.
        vor {n} Std.
        vor {n} T.
        Firewall: Eingehendes TCP 7443 und UDP 1024–65535 aus deinem Tailnet zulassen oder der Tailscale-Schnittstelle (tailscale0 unter Linux) vertrauen.
        Firewall: Eingehendes TCP 7444 (Direktnetzwerk-Port, bei Änderung deinen eigenen Port) und UDP 1024–65535 (Medien) in der Host-Firewall zulassen.
        Zugriff
        Ausstehende Anfragen
        Genehmigte Geräte
        Keine ausstehenden Anfragen
        Keine genehmigten Geräte
        Wird geladen…
        Genehmigen
        Ablehnen
        Widerrufen
        Unbeaufsichtigt
        {count} aktive Sitzung(en)
        {ip} · angefragt {time}
        {ip} · {sessions} · zuletzt gesehen {time}
        Unbekanntes Gerät
        unbekannte IP
        Kopplungscode {code}
        Gerätegrenze erreicht. Widerrufe zuerst ein Gerät.
        Blockierte Quellen
        Keine blockierten Quellen
        Diese Quellen wurden abgelehnt und werden auf dem Datenträger gespeichert, bis sie entfernt werden. Das Entfernen einer Quelle hebt nur die Blockierung auf, damit sie erneut Zugriff anfordern kann; sie wird dadurch nicht genehmigt.
        Entfernen
        Serve
        Direkt
        """),
        ("fr", """
        TailRemote · Local
        TailRemote · {count} connecté(s)
        Recherche d’appareils…
        Aucun autre bureau en ligne
        {name} · Contrôle ce Mac
        {name} · Indisponible
        Afficher la fenêtre
        Se connecter à Tailscale
        Rechercher des mises à jour…
        Mise à jour disponible (v{version})…
        Quitter TailRemote
        Quitter
        {count} connecté(s)
        Prêt
        À configurer
        Hors ligne
        Autorisations macOS requises
        Enregistrement de l’écran
        Afficher l’écran de ce Mac
        Accessibilité
        Contrôler souris et clavier
        Autoriser
        Autorisé
        Partager ce Mac
        Scannez avec votre téléphone ou copiez le lien
        Connexion à Tailscale…
        Copié
        Copier le lien
        Activez les certificats HTTPS dans la console Tailscale
        Ouvrir la console
        Télécharger Tailscale
        Tailscale n’est pas installé.
        Réseau direct
        Toutes les interfaces actives · choisissez une adresse
        Autoriser aussi Wi-Fi, EasyTier, NetBird ou WireGuard
        Cliquer pour modifier le port
        Port du réseau direct
        Appliquer
        1024-65535 (hors 7443 et 17581)
        Saisissez un port entre 1024 et 65535 (hors 7443 et 17581).
        Mes appareils
        Recherche d’autres appareils…
        Aucun autre appareil
        Ouvrez TailRemote sur un autre ordinateur ou scannez le QR code ci-dessus.
        Contrôle ce Mac
        En ligne
        Hors ligne
        Se connecter
        Connecté
        Afficher
        Déverrouillage à distance
        Autoriser la saisie du mot de passe à distance sur l’écran verrouillé
        Ouvrir avec la session
        Téléchargement de v{version}… {pct}\u{00A0}%
        Vérification…
        Installation et redémarrage…
        À jour
        TailRemote {version} est la dernière version disponible.
        OK
        Mise à jour disponible (v{version})
        Voir la page de publication
        Mettre à jour
        Plus tard
        Copier pour l’IA
        Copié · Coller dans l’IA
        Réveiller
        Réveil en cours…
        Aucun relais LAN
        Échec du réveil
        à l’instant
        il y a {n} min
        il y a {n} h
        il y a {n} j
        Pare-feu : autorisez le trafic entrant TCP 7443 et UDP 1024–65535 depuis votre tailnet, ou faites confiance à l’interface Tailscale (tailscale0 sous Linux).
        Pare-feu : autorisez le trafic entrant TCP 7444 (port du réseau direct, ou votre port personnalisé si vous l’avez modifié) et UDP 1024–65535 (média) dans le pare-feu de l’hôte.
        Accès
        Demandes en attente
        Appareils approuvés
        Aucune demande en attente
        Aucun appareil approuvé
        Chargement…
        Approuver
        Refuser
        Révoquer
        Sans surveillance
        {count} session(s) active(s)
        {ip} · demandé {time}
        {ip} · {sessions} · vu pour la dernière fois {time}
        Appareil inconnu
        IP inconnue
        Code d’appairage {code}
        Limite d’appareils atteinte. Révoquez d’abord un appareil.
        Sources bloquées
        Aucune source bloquée
        Ces sources ont été refusées et sont enregistrées sur le disque jusqu’à leur retrait. En retirer une lève uniquement le blocage pour qu’elle puisse redemander l’accès ; cela ne l’approuve pas.
        Retirer
        Serve
        Direct
        """),
        ("es", """
        TailRemote · Local
        TailRemote · {count} conectado(s)
        Buscando equipos…
        No hay otros escritorios en línea
        {name} · Controlando este Mac
        {name} · No disponible
        Mostrar ventana
        Conectar a Tailscale
        Buscar actualizaciones…
        Actualización disponible (v{version})…
        Salir de TailRemote
        Salir
        {count} conectado(s)
        Listo
        Sin configurar
        Sin conexión
        Se requieren permisos de macOS
        Grabación de pantalla
        Ver la pantalla de este Mac
        Accesibilidad
        Controlar ratón y teclado
        Permitir
        Permitido
        Compartir este Mac
        Escanea con tu teléfono o copia el enlace
        Conectando a Tailscale…
        Copiado
        Copiar enlace
        Activa los certificados HTTPS en la consola de Tailscale
        Abrir consola
        Descargar Tailscale
        Tailscale no está instalado.
        Red directa
        Todas las interfaces activas · elige una dirección
        Permitir también Wi-Fi, EasyTier, NetBird o WireGuard
        Haz clic para cambiar el puerto
        Puerto de red directa
        Aplicar
        1024-65535 (excepto 7443 y 17581)
        Introduce un puerto entre 1024 y 65535 (excepto 7443 y 17581).
        Mis dispositivos
        Buscando otros dispositivos…
        Aún no hay otros dispositivos
        Abre TailRemote en otro equipo o escanea el código QR de arriba con tu teléfono.
        Controlando este Mac
        En línea
        Sin conexión
        Conectar
        Conectado
        Mostrar
        Desbloqueo remoto
        Permitir escribir la contraseña a distancia en la pantalla de bloqueo de macOS
        Abrir al iniciar sesión
        Descargando v{version}… {pct}%
        Verificando actualización…
        Instalando y reiniciando…
        Estás al día
        TailRemote {version} es la versión más reciente.
        Aceptar
        Actualización disponible (v{version})
        Ver página de lanzamiento
        Actualizar ahora
        Más tarde
        Copiar para IA
        Copiado · Pegar en IA
        Despertar
        Despertando…
        Sin relay LAN
        Error al despertar
        ahora mismo
        hace {n} min
        hace {n} h
        hace {n} d
        Firewall: permite el tráfico entrante TCP 7443 y UDP 1024–65535 desde tu tailnet, o confía en la interfaz Tailscale (tailscale0 en Linux).
        Firewall: permite el tráfico entrante TCP 7444 (puerto de red directa, o tu puerto personalizado si lo cambiaste) y UDP 1024–65535 (multimedia) en el firewall del host.
        Acceso
        Solicitudes pendientes
        Dispositivos aprobados
        No hay solicitudes pendientes
        No hay dispositivos aprobados
        Cargando…
        Aprobar
        Denegar
        Revocar
        Sin supervisión
        {count} sesión(es) activa(s)
        {ip} · solicitado {time}
        {ip} · {sessions} · visto por última vez {time}
        Dispositivo desconocido
        IP desconocida
        Código de emparejamiento {code}
        Se alcanzó el límite de dispositivos. Revoca uno primero.
        Orígenes bloqueados
        No hay orígenes bloqueados
        Estos orígenes fueron denegados y se almacenan en el disco hasta que se quiten. Quitar uno solo levanta el bloqueo para que pueda volver a solicitar acceso; no lo aprueba.
        Quitar
        Serve
        Directa
        """),
        ("pt", """
        TailRemote · Local
        TailRemote · {count} conectado(s)
        Procurando computadores…
        Nenhum outro desktop online
        {name} · Controlando este Mac
        {name} · Indisponível
        Mostrar janela
        Conectar ao Tailscale
        Verificar atualizações…
        Atualização disponível (v{version})…
        Encerrar TailRemote
        Sair
        {count} conectado(s)
        Pronto
        Configurar
        Offline
        Permissões do macOS necessárias
        Gravação de Tela
        Ver a tela deste Mac
        Acessibilidade
        Controlar mouse e teclado
        Permitir
        Permitido
        Compartilhar este Mac
        Escaneie com seu celular ou copie o link
        Conectando ao Tailscale…
        Copiado
        Copiar link
        Ative os certificados HTTPS no console do Tailscale
        Abrir console
        Baixar Tailscale
        O Tailscale não está instalado.
        Rede direta
        Todas as interfaces ativas · escolha um endereço
        Permitir também Wi-Fi, EasyTier, NetBird ou WireGuard
        Clique para alterar a porta
        Porta de rede direta
        Aplicar
        1024-65535 (exceto 7443 e 17581)
        Digite uma porta entre 1024 e 65535 (exceto 7443 e 17581).
        Meus dispositivos
        Procurando outros dispositivos…
        Ainda não há outros dispositivos
        Abra o TailRemote em outro computador para conectar com um clique, ou escaneie o código QR acima.
        Controlando este Mac
        Online
        Offline
        Conectar
        Conectado
        Mostrar
        Desbloqueio remoto
        Permitir digitar sua senha na tela bloqueada do macOS
        Abrir ao iniciar sessão
        Baixando v{version}… {pct}%
        Verificando atualização…
        Instalando e reiniciando…
        Tudo atualizado
        TailRemote {version} já é a versão mais recente.
        OK
        Atualização disponível (v{version})
        Ver página de lançamento
        Atualizar agora
        Mais tarde
        Copiar para IA
        Copiado · Cole na IA
        Acordar
        Acordando…
        Sem relay LAN
        Falha ao acordar
        agora
        há {n} min
        há {n} h
        há {n} d
        Firewall: permita tráfego de entrada TCP 7443 e UDP 1024–65535 do seu tailnet, ou confie na interface Tailscale (tailscale0 no Linux).
        Firewall: permita tráfego de entrada TCP 7444 (porta da rede direta, ou sua porta personalizada se a alterou) e UDP 1024–65535 (mídia) no firewall do host.
        Acesso
        Pedidos pendentes
        Dispositivos aprovados
        Nenhum pedido pendente
        Nenhum dispositivo aprovado
        Carregando…
        Aprovar
        Negar
        Revogar
        Sem supervisão
        {count} sessão(ões) ativa(s)
        {ip} · solicitado {time}
        {ip} · {sessions} · visto por último {time}
        Dispositivo desconhecido
        IP desconhecido
        Código de pareamento {code}
        Limite de dispositivos atingido. Revogue um dispositivo primeiro.
        Origens bloqueadas
        Nenhuma origem bloqueada
        Essas origens foram negadas e são armazenadas no disco até serem removidas. Remover uma apenas desbloqueia para que ela possa solicitar acesso novamente; isso não a aprova.
        Remover
        Serve
        Direta
        """),
    ]
}
