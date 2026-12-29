import AppKit

@MainActor
final class HubAccessView {
    let content = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 9)

    var onApprove: ((String) -> Void)?
    var onDeny: ((String) -> Void)?
    var onRevoke: ((String) -> Void)?
    var onStartSelfEnroll: (() -> Void)?
    var onCancelSelfEnroll: (() -> Void)?

    private let thisBrowserTitleLabel = HubTheme.makeLabel("", size: 12, weight: .semibold, color: .secondaryLabelColor)
    private let thisBrowserCard = HubTheme.makeCard(cornerRadius: 14, hasShadow: true)
    private let thisBrowserStack = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 0)
    private let pendingTitleLabel = HubTheme.makeLabel("", size: 12, weight: .semibold, color: .secondaryLabelColor)
    private let pendingCard = HubTheme.makeCard(cornerRadius: 14, hasShadow: true)
    private let pendingStack = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 0)
    private let devicesTitleLabel = HubTheme.makeLabel("", size: 12, weight: .semibold, color: .secondaryLabelColor)
    private let devicesCard = HubTheme.makeCard(cornerRadius: 14, hasShadow: true)
    private let devicesStack = HubTheme.makeStack(orientation: .vertical, alignment: .width, spacing: 0)
    private let errorLabel = HubTheme.makeLabel("", size: 12, color: .systemRed, singleLine: false)
    private let startBrowserButton = ModernButton(variant: .primary, compact: true, title: "")
    private let cancelEnrollButton = ModernButton(variant: .secondary, compact: true, title: "")

    init() {
        content.addArrangedSubview(thisBrowserTitleLabel)
        content.addArrangedSubview(thisBrowserCard)
        content.addArrangedSubview(pendingTitleLabel)
        content.addArrangedSubview(pendingCard)
        content.addArrangedSubview(devicesTitleLabel)
        content.addArrangedSubview(devicesCard)
        content.addArrangedSubview(errorLabel)
        thisBrowserCard.addSubview(thisBrowserStack)
        thisBrowserStack.pinEdges(to: thisBrowserCard)
        pendingCard.addSubview(pendingStack)
        pendingStack.pinEdges(to: pendingCard)
        devicesCard.addSubview(devicesStack)
        devicesStack.pinEdges(to: devicesCard)
        errorLabel.maximumNumberOfLines = 2
        startBrowserButton.onClick = { [weak self] in self?.onStartSelfEnroll?() }
        cancelEnrollButton.onClick = { [weak self] in self?.onCancelSelfEnroll?() }
    }

    func update(state: HubState, lang: AppLanguage) {
        thisBrowserTitleLabel.stringValue = lang.t("access.thisBrowserTitle")
        for view in thisBrowserStack.arrangedSubviews {
            thisBrowserStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        startBrowserButton.configure(title: lang.t("access.thisBrowserStart"))
        cancelEnrollButton.configure(title: lang.t("access.thisBrowserCancel"))
        startBrowserButton.isEnabled = !state.accessSelfEnrollBusy && !state.accessSelfEnrollActive
        cancelEnrollButton.isEnabled = !state.accessSelfEnrollBusy && state.accessSelfEnrollActive
        cancelEnrollButton.isHidden = !state.accessSelfEnrollActive
        var browserRows: [NSView] = [makeMetaLabel(lang.t("access.thisBrowserBody"))]
        if state.accessSelfEnrollActive {
            browserRows.append(makeMetaLabel(lang.t("access.thisBrowserActive")))
        }
        let browserButtons = HubTheme.makeStack(
            [startBrowserButton, cancelEnrollButton],
            orientation: .horizontal,
            alignment: .centerY,
            spacing: 8
        )
        browserRows.append(browserButtons)
        thisBrowserStack.addArrangedSubview(wrapRow(HubTheme.makeStack(
            browserRows,
            orientation: .vertical,
            alignment: .width,
            spacing: 8
        )))

        pendingTitleLabel.stringValue = lang.t("access.pendingTitle")
        devicesTitleLabel.stringValue = lang.t("access.devicesTitle")

        for view in pendingStack.arrangedSubviews {
            pendingStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        let pendingItems = state.accessPending
        if pendingItems.isEmpty {
            pendingStack.addArrangedSubview(Self.emptyLabel(lang.t("access.noPending")))
        } else {
            for (index, item) in pendingItems.enumerated() {
                if index > 0 { pendingStack.addArrangedSubview(HubTheme.makeDivider(alpha: 0.35, leadingInset: 12)) }
                pendingStack.addArrangedSubview(makePendingRow(item: item, state: state, lang: lang))
            }
        }

        for view in devicesStack.arrangedSubviews {
            devicesStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        let devices = state.accessDevices
        if devices.isEmpty {
            devicesStack.addArrangedSubview(Self.emptyLabel(lang.t("access.noDevices")))
        } else {
            for (index, item) in devices.enumerated() {
                if index > 0 { devicesStack.addArrangedSubview(HubTheme.makeDivider(alpha: 0.35, leadingInset: 12)) }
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
        label.lineBreakMode = .byTruncatingTail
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

    private func makePendingRow(item: HostAccessPending, state: HubState, lang: AppLanguage) -> NSView {
        let busy = state.accessBusyID == item.id
        let codeLabel = HubTheme.makeLabel(item.code, size: 17, weight: .bold, monospaced: true)
        let metaText = lang.t("access.pendingMeta", [
            "ip": item.ip.isEmpty ? "unknown" : item.ip,
            "time": lang.relativeTime(from: item.createdAt)
        ])
        let uaText = item.userAgent.isEmpty ? metaText : metaText + " · " + item.userAgent
        let metaLabel = makeMetaLabel(uaText)

        let approveButton = ModernButton(
            variant: .primary,
            compact: true,
            title: lang.t("access.approve"),
            onClick: { [weak self] in self?.onApprove?(item.id) }
        )
        let denyButton = ModernButton(
            variant: .secondary,
            compact: true,
            title: lang.t("access.deny"),
            onClick: { [weak self] in self?.onDeny?(item.id) }
        )
        approveButton.isEnabled = !busy
        denyButton.isEnabled = !busy
        approveButton.customAccessibilityLabel = lang.t("access.approve") + " " + item.code
        denyButton.customAccessibilityLabel = lang.t("access.deny") + " " + item.code

        let topRow = HubTheme.makeStack(
            [codeLabel, HubTheme.makeSpacer(), approveButton, denyButton],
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

    private func makeDeviceRow(item: HostAccessDevice, state: HubState, lang: AppLanguage) -> NSView {
        let busy = state.accessBusyID == item.id
        let titleText = item.name.isEmpty
            ? (item.login.isEmpty ? (item.peer.isEmpty ? item.ip : item.peer) : item.login)
            : item.name
        let titleLabel = HubTheme.makeLabel(titleText.isEmpty ? "Device" : titleText, size: 13, weight: .semibold)
        let revokeButton = ModernButton(
            variant: .secondary,
            compact: true,
            title: lang.t("access.revoke"),
            onClick: { [weak self] in self?.onRevoke?(item.id) }
        )
        revokeButton.isEnabled = !busy
        revokeButton.customAccessibilityLabel = lang.t("access.revoke") + " " + titleText

        var metaText = lang.t("access.deviceMeta", [
            "ip": item.ip.isEmpty ? "unknown" : item.ip,
            "sessions": "\(item.activeSessions)",
            "time": lang.relativeTime(from: item.lastSeen)
        ])
        if item.unattended {
            metaText = lang.t("access.unattended") + " · " + metaText
        }
        let metaLabel = makeMetaLabel(item.userAgent.isEmpty ? metaText : metaText + " · " + item.userAgent)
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
