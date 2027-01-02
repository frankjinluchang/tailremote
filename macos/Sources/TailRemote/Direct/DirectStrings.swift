extension AppLanguage {
    static let pairKeys = [
        "pair.title", "pair.body", "pair.approve", "pair.deny", "pair.revoke", "pair.revokeFailed"
    ]

    static let pairStrings = [
        "en": [
            "Allow \"{name}\" to control this Mac?",
            "IP: {ip}\nPairing code: {code}\nDenying stores this IP on disk and blocks it until removed. Removing the block only lets the source ask again; it does not approve access.",
            "Approve", "Deny", "Revoke Trust",
            "Couldn’t remove this device from the trusted list."
        ],
        "zh-Hans": [
            "允许“{name}”控制这台 Mac 吗？",
            "IP：{ip}\n配对代码：{code}\n拒绝会将该 IP 存储在磁盘上并阻止它，直到被移除。之后移除该项只会让此来源再次请求访问；这并不代表批准访问。",
            "批准", "拒绝", "撤销信任",
            "无法将此设备从信任列表中移除。"
        ],
        "zh-Hant": [
            "允許「{name}」控制這台 Mac 嗎？",
            "IP：{ip}\n配對代碼：{code}\n拒絕會將此 IP 儲存在磁碟上並封鎖它，直到被移除。之後移除該項只會讓此來源再次要求存取；這並不代表核准存取。",
            "核准", "拒絕", "撤銷信任",
            "無法從信任清單中移除此裝置。"
        ],
        "ja": [
            "「{name}」によるこのMacの操作を許可しますか？",
            "IP：{ip}\nペアリングコード：{code}\n拒否すると、この IP をディスクに保存して削除されるまでブロックします。後でブロックを解除しても、この送信元が再度アクセスを要求できるようになるだけで、アクセスは承認されません。",
            "承認", "拒否", "信頼を取り消す",
            "このデバイスを信頼済みリストから削除できませんでした。"
        ],
        "ko": [
            "‘{name}’이(가) 이 Mac을 제어하도록 허용하시겠습니까?",
            "IP: {ip}\n페어링 코드: {code}\n거부하면 이 IP를 디스크에 저장하고 삭제될 때까지 차단합니다. 나중에 이 항목을 삭제해도 이 소스가 다시 접근을 요청할 수 있을 뿐, 접근이 승인되지는 않습니다.",
            "승인", "거부", "신뢰 취소",
            "신뢰하는 기기 목록에서 이 기기를 삭제할 수 없습니다."
        ],
        "de": [
            "Darf „{name}“ diesen Mac steuern?",
            "IP: {ip}\nKopplungscode: {code}\nWenn du ablehnst, wird diese IP auf dem Datenträger gespeichert und bis zum Entfernen blockiert. Das Entfernen der Quelle erlaubt ihr nur, erneut anzufragen; sie wird dadurch nicht genehmigt.",
            "Genehmigen", "Ablehnen", "Vertrauen widerrufen",
            "Das Gerät konnte nicht aus der Liste der vertrauenswürdigen Geräte entfernt werden."
        ],
        "fr": [
            "Autoriser « {name} » à contrôler ce Mac ?",
            "IP : {ip}\nCode d’appairage : {code}\nUn refus enregistre cette adresse IP sur le disque et la bloque jusqu’à son retrait. Retirer la source lui permet seulement de redemander l’accès ; cela ne l’approuve pas.",
            "Approuver", "Refuser", "Révoquer la confiance",
            "Impossible de retirer cet appareil de la liste des appareils de confiance."
        ],
        "es": [
            "¿Permitir que «{name}» controle este Mac?",
            "IP: {ip}\nCódigo de emparejamiento: {code}\nSi rechazas la solicitud, esta IP se almacena en el disco y queda bloqueada hasta que se quite. Quitar la fuente solo le permite volver a solicitar acceso; no la aprueba.",
            "Aprobar", "Rechazar", "Dejar de confiar",
            "No se pudo quitar el dispositivo de la lista de confianza."
        ],
        "pt": [
            "Permitir que “{name}” controle este Mac?",
            "IP: {ip}\nCódigo de pareamento: {code}\nSe você recusar, este IP será armazenado no disco e ficará bloqueado até ser removido. Remover a origem apenas permite que ela solicite acesso novamente; isso não a aprova.",
            "Aprovar", "Recusar", "Deixar de confiar",
            "Não foi possível remover este dispositivo da lista de dispositivos confiáveis."
        ]
    ]
}
