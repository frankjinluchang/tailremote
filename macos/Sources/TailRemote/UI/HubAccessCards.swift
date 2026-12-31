import AppKit

// MARK: - Access View (pending requests + approved devices)

@MainActor
final class HubAccessView {
    let content = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 9)

    var onApproveOnce: ((String) -> Void)?
    var onApproveTrust: ((String) -> Void)?
    var onDeny: ((String) -> Void)?
    var onRevoke: ((String) -> Void)?

    private let pendingTitleLabel = HubTheme.makeLabel("", size: 12, weight: .semibold, color: .secondaryLabelColor)
    private let pendingCard = HubTheme.makeCard(cornerRadius: 14, hasShadow: true)
    private let pendingStack = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 0)
    private let devicesTitleLabel = HubTheme.makeLabel("", size: 12, weight: .semibold, color: .secondaryLabelColor)
    private let devicesCard = HubTheme.makeCard(cornerRadius: 14, hasShadow: true)
    private let devicesStack = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 0)
    private let errorLabel = HubTheme.makeLabel("", size: 12, color: .systemRed, singleLine: false)

    init() {
        content.addArrangedSubview(pendingTitleLabel)
        content.addArrangedSubview(pendingCard)
        content.addArrangedSubview(devicesTitleLabel)
        content.addArrangedSubview(devicesCard)
        content.addArrangedSubview(errorLabel)
        pendingCard.addSubview(pendingStack)
        pendingStack.pinEdges(to: pendingCard)
        devicesCard.addSubview(devicesStack)
        devicesStack.pinEdges(to: devicesCard)
        errorLabel.maximumNumberOfLines = 2
        errorLabel.isHidden = true
    }

    func update(state: HubState, lang: AppLanguage) {
        pendingTitleLabel.stringValue = lang.t("access.pendingTitle")
        devicesTitleLabel.stringValue = lang.t("access.devicesTitle")

        reset(pendingStack)
        let pendingItems = state.accessPending
        if !state.accessLoaded {
            pendingStack.addArrangedSubview(Self.emptyLabel(lang.t("access.loading")))
        } else if pendingItems.isEmpty {
            pendingStack.addArrangedSubview(Self.emptyLabel(lang.t("access.noPending")))
        } else {
            for (index, item) in pendingItems.enumerated() {
                if index > 0 {
                    pendingStack.addArrangedSubview(HubTheme.makeDivider(alpha: 0.35, leadingInset: 12))
                }
                pendingStack.addArrangedSubview(makePendingRow(item: item, state: state, lang: lang))
            }
        }

        reset(devicesStack)
        let devices = state.accessDevices
        if !state.accessLoaded {
            devicesStack.addArrangedSubview(Self.emptyLabel(lang.t("access.loading")))
        } else if devices.isEmpty {
            devicesStack.addArrangedSubview(Self.emptyLabel(lang.t("access.noDevices")))
        } else {
            for (index, item) in devices.enumerated() {
                if index > 0 {
                    devicesStack.addArrangedSubview(HubTheme.makeDivider(alpha: 0.35, leadingInset: 12))
                }
                devicesStack.addArrangedSubview(makeDeviceRow(item: item, state: state, lang: lang))
            }
        }

        if let error = state.accessError, !error.isEmpty {
            errorLabel.stringValue = error
            errorLabel.isHidden = false
        } else {
            errorLabel.stringValue = ""
            errorLabel.isHidden = true
        }
    }

    private func reset(_ stack: NSStackView) {
        for view in stack.arrangedSubviews {
            stack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
    }

    private static func emptyLabel(_ text: String) -> NSView {
        let label = HubTheme.makeLabel(text, size: 12.5, color: .secondaryLabelColor, singleLine: false)
        let container = NSView()
        container.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(label)
        label.pinEdges(to: container, horizontal: 14, vertical: 12)
        return container
    }

    private func makeMetaLabel(_ text: String) -> NSTextField {
        let label = HubTheme.makeLabel(text, size: 11.5, color: .secondaryLabelColor, singleLine: false)
        label.maximumNumberOfLines = 2
        label.lineBreakMode = .byWordWrapping
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return label
    }

    private func wrapRow(_ stack: NSStackView) -> NSView {
        let container = NSView()
        container.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(stack)
        stack.pinEdges(to: container, horizontal: 12, vertical: 10)
        return container
    }

    private func displayName(name: String, login: String?, ip: String, lang: AppLanguage) -> String {
        if !name.isEmpty { return name }
        if let login, !login.isEmpty { return login }
        if !ip.isEmpty { return ip }
        return lang.t("access.unknownDevice")
    }

    private func makePendingRow(item: AccessPending, state: HubState, lang: AppLanguage) -> NSView {
        let busy = state.accessBusyID != nil
        let code = item.code.isEmpty ? "—" : item.code
        let titleText = displayName(name: item.name, login: item.login, ip: item.ip, lang: lang)

        let codeLabel = HubTheme.makeLabel(code, size: 17, weight: .bold, monospaced: true)
        codeLabel.setContentHuggingPriority(.required, for: .horizontal)
        codeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        codeLabel.toolTip = lang.t("access.codeA11y", ["code": code])

        let titleLabel = HubTheme.makeLabel(titleText, size: 13, weight: .semibold)
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let ip = item.ip.isEmpty ? lang.t("access.unknownIP") : item.ip
        var metaText = lang.t("access.pendingMeta", [
            "ip": ip,
            "time": lang.relativeTime(from: item.createdAt)
        ])
        if !item.platform.isEmpty {
            metaText += " · " + item.platform
        }
        let metaLabel = makeMetaLabel(metaText)

        let onceButton = ModernButton(
            variant: .secondary,
            compact: true,
            title: lang.t("access.once"),
            onClick: { [weak self] in self?.onApproveOnce?(item.id) }
        )
        let trustButton = ModernButton(
            variant: .primary,
            compact: true,
            title: lang.t("access.trust"),
            onClick: { [weak self] in self?.onApproveTrust?(item.id) }
        )
        let denyButton = ModernButton(
            variant: .secondary,
            compact: true,
            title: lang.t("access.deny"),
            onClick: { [weak self] in self?.onDeny?(item.id) }
        )

        let atDeviceLimit = state.accessDevices.count >= state.accessMaxDevices
        onceButton.isEnabled = !busy
        trustButton.isEnabled = !busy && !atDeviceLimit
        denyButton.isEnabled = !busy
        if atDeviceLimit {
            trustButton.toolTip = lang.t("access.deviceLimit")
        } else {
            trustButton.toolTip = lang.t("access.approve")
        }
        onceButton.customAccessibilityLabel = lang.t("access.once") + " " + titleText
        trustButton.customAccessibilityLabel = lang.t("access.trust") + " " + titleText
        denyButton.customAccessibilityLabel = lang.t("access.deny") + " " + titleText

        let titleStack = HubTheme.makeStack(
            [titleLabel, metaLabel],
            orientation: .vertical,
            alignment: .leading,
            spacing: 2
        )
        let topRow = HubTheme.makeStack(
            [codeLabel, titleStack],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 10
        )
        let buttonsRow = HubTheme.makeStack(
            [HubTheme.makeSpacer(), onceButton, trustButton, denyButton],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 6
        )
        let stack = HubTheme.makeStack(
            [topRow, buttonsRow],
            orientation: .vertical,
            alignment: .width,
            spacing: 8
        )
        return wrapRow(stack)
    }

    private func makeDeviceRow(item: AccessDevice, state: HubState, lang: AppLanguage) -> NSView {
        let busy = state.accessBusyID != nil
        let titleText = displayName(name: item.name, login: item.login, ip: item.ip, lang: lang)

        let titleLabel = HubTheme.makeLabel(titleText, size: 13, weight: .semibold)
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let ip = item.ip.isEmpty ? lang.t("access.unknownIP") : item.ip
        let sessionsText = lang.t("access.sessions", ["count": "\(item.activeSessions)"])
        var metaText = lang.t("access.deviceMeta", [
            "ip": ip,
            "sessions": sessionsText,
            "time": lang.relativeTime(from: item.lastSeen)
        ])
        if item.unattended {
            metaText = lang.t("access.unattended") + " · " + metaText
        }
        if !item.platform.isEmpty {
            metaText += " · " + item.platform
        }
        let metaLabel = makeMetaLabel(metaText)

        let revokeButton = ModernButton(
            variant: .secondary,
            compact: true,
            title: lang.t("access.revoke"),
            onClick: { [weak self] in self?.onRevoke?(item.id) }
        )
        revokeButton.isEnabled = !busy
        revokeButton.customAccessibilityLabel = lang.t("access.revoke") + " " + titleText

        let topRow = HubTheme.makeStack(
            [titleLabel, HubTheme.makeSpacer(), revokeButton],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 6
        )
        let stack = HubTheme.makeStack(
            [topRow, metaLabel],
            orientation: .vertical,
            alignment: .width,
            spacing: 4
        )
        return wrapRow(stack)
    }
}
