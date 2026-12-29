import AppKit

@MainActor
final class DirectTLSCard {
    let view = NSView()

    var onCopyFingerprint: (() -> Void)?
    var onCopyShortCode: (() -> Void)?
    var onSaveCertificate: (() -> Void)?
    var onShowTrustHelp: (() -> Void)?
    var onRotateCertificate: (() -> Void)?

    private let card = HubTheme.makeCard(cornerRadius: 10, hasShadow: false)
    private let titleLabel = HubTheme.makeLabel("", size: 12.5, weight: .semibold)
    private let noteLabel = HubTheme.makeLabel("", size: 11.5, color: .secondaryLabelColor, singleLine: false)
    private let hashLabel = HubTheme.makeLabel("", size: 11, monospaced: true, singleLine: false)
    private let codeLabel = HubTheme.makeLabel("", size: 11.5, weight: .medium, monospaced: true)
    private let validityLabel = HubTheme.makeLabel("", size: 11.5, color: .secondaryLabelColor, singleLine: false)
    private let pathLabel = HubTheme.makeLabel("", size: 11, monospaced: true, color: .secondaryLabelColor, singleLine: false)
    private let rotatedLabel = HubTheme.makeLabel("", size: 11.5, color: .systemOrange, singleLine: false)
    private let copyHashButton = ModernButton(variant: .secondary, compact: true)
    private let copyCodeButton = ModernButton(variant: .secondary, compact: true)
    private let saveButton = ModernButton(variant: .secondary, compact: true)
    private let trustButton = ModernButton(variant: .secondary, compact: true)
    private let rotateButton = ModernButton(variant: .secondary, compact: true)

    init() {
        view.translatesAutoresizingMaskIntoConstraints = false
        card.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(card)
        card.pinEdges(to: view)

        noteLabel.maximumNumberOfLines = 4
        noteLabel.preferredMaxLayoutWidth = 390
        hashLabel.maximumNumberOfLines = 4
        hashLabel.isSelectable = true
        hashLabel.lineBreakMode = .byCharWrapping
        hashLabel.preferredMaxLayoutWidth = 390
        validityLabel.maximumNumberOfLines = 2
        pathLabel.maximumNumberOfLines = 2
        pathLabel.isSelectable = true
        pathLabel.lineBreakMode = .byTruncatingMiddle
        rotatedLabel.maximumNumberOfLines = 4
        rotatedLabel.preferredMaxLayoutWidth = 390

        copyHashButton.onClick = { [weak self] in self?.onCopyFingerprint?() }
        copyCodeButton.onClick = { [weak self] in self?.onCopyShortCode?() }
        saveButton.onClick = { [weak self] in self?.onSaveCertificate?() }
        trustButton.onClick = { [weak self] in self?.onShowTrustHelp?() }
        rotateButton.onClick = { [weak self] in self?.onRotateCertificate?() }

        let copyRow = HubTheme.makeStack(
            [copyHashButton, copyCodeButton],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 6
        )
        let saveRow = HubTheme.makeStack(
            [saveButton, trustButton, HubTheme.makeSpacer(minWidth: 4)],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 6
        )
        let rotateRow = HubTheme.makeStack(
            [HubTheme.makeSpacer(minWidth: 4), rotateButton],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 6
        )
        let stack = HubTheme.makeStack(
            [
                titleLabel, noteLabel, hashLabel, codeLabel, validityLabel, pathLabel, rotatedLabel,
                copyRow, saveRow, rotateRow
            ],
            orientation: .vertical,
            alignment: .width,
            spacing: 7
        )
        card.addSubview(stack)
        stack.pinEdges(to: card, inset: 12)
    }

    func update(state: HubState, lang: AppLanguage) {
        titleLabel.stringValue = lang.t("tls.certTitle")
        noteLabel.stringValue = lang.t("tls.certSummary")
        hashLabel.stringValue = lang.t("tls.shaValue", [
            "hash": HostTLSFingerprint.display(state.directTLSSHA256)
        ])
        codeLabel.stringValue = lang.t("tls.codeValue", [
            "code": state.directTLSShortCode
        ])
        if let notAfter = state.directTLSNotAfter {
            let formatted = DateFormatter.localizedString(
                from: notAfter,
                dateStyle: .medium,
                timeStyle: .short
            )
            validityLabel.stringValue = lang.t("tls.validUntil", ["date": formatted])
            validityLabel.isHidden = false
        } else {
            validityLabel.stringValue = ""
            validityLabel.isHidden = true
        }
        if state.directTLSCertPath.isEmpty {
            pathLabel.stringValue = ""
            pathLabel.isHidden = true
        } else {
            pathLabel.stringValue = lang.t("tls.certPathValue", ["path": state.directTLSCertPath])
            pathLabel.toolTip = state.directTLSCertPath
            pathLabel.isHidden = false
        }
        rotatedLabel.stringValue = lang.t("tls.rotated")
        rotatedLabel.isHidden = !state.directTLSRotated

        copyHashButton.configure(
            title: state.directTLSCopiedKind == "sha256"
                ? lang.t("tls.copied")
                : lang.t("tls.copySHA")
        )
        copyCodeButton.configure(
            title: state.directTLSCopiedKind == "code"
                ? lang.t("tls.copied")
                : lang.t("tls.copyCode")
        )
        saveButton.configure(title: lang.t("tls.save"))
        trustButton.configure(title: lang.t("tls.trust"))
        rotateButton.configure(title: lang.t("tls.rotate"))
    }
}
