import { installBarDrag } from './mobile-ui.js';
import { api } from './api.js';
import {
  APPROVAL_POLL_INTERVAL_MS,
  APPROVAL_REQUEST_MAX_ATTEMPTS,
  approvalExpiryMs,
  approvalRequestOutcome,
  approvalRequestRetryDelayMs,
  approvalResultOutcome,
  approvalResultRetryDelayMs,
} from './approval.js';
import { displayModeControls, getDisplayModeVersion, resolveOfferMaxSize, viewerMatchTarget, windowsDisplayModes } from './display-mode.js';
import { localizeError, onLanguageChange, t } from './i18n.js';
import { el, formatNetworkPath, renderStreamPanel, segmentedField } from './panel-stream.js';

export { formatNetworkPath };

const $ = (id) => document.getElementById(id);

const FORK_RELEASE_TAG_BASE = 'https://github.com/frankjinluchang/tailremote/releases/tag/';
const RELEASE_URL_HOSTS = new Set(['github.com']);

// A host may expose the release page URL from the update feed. Only open an
// absolute https GitHub URL: reject script/http/relative/malformed values and
// never let a host-supplied URL turn the viewer into an open redirect to an
// arbitrary origin.
function safeReleaseUrl(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value || /[\u0000-\u0020\u007f]/.test(value)) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.username || url.password) return null;
  if (!RELEASE_URL_HOSTS.has(url.hostname)) return null;
  return value;
}

function forkReleaseTagUrl(version) {
  const value = typeof version === 'string' ? version.trim() : '';
  if (!value || !/^[0-9A-Za-z][0-9A-Za-z._+-]*$/.test(value)) return null;
  return FORK_RELEASE_TAG_BASE + 'v' + value;
}

function releaseUrlForUpdate(update) {
  if (!update) return null;
  const raw = update.releaseUrl;
  if (raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '')) {
    // Absent releaseUrl falls back to the fork tag page for the available
    // version; never fall back to the upstream repository.
    return safeReleaseUrl(forkReleaseTagUrl(update.available));
  }
  return safeReleaseUrl(raw);
}

function formatDisplayMeta(d) {
  const scaleText = Number((d.pixelWidth / d.width).toFixed(2)) + '×';
  return `${d.width} × ${d.height} · ${scaleText}`;
}

function rowIconSvg(d) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.75');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  svg.append(path);
  return svg;
}

export function installPanels({
  panel,
  toolbar,
  zoom,
  touchViewer,
  input,
  getHost,
  setHost,
  getDisplay,
  setDisplay,
  getPrefs,
  getSwapCtrlCmd,
  setSwapCtrlCmd,
  getCurrent,
  save,
  streamMode,
  enqueueStreamUpdate,
  selectDisplay,
  beginSelection,
  getSelectionGeneration,
  isSelectionCurrent,
  connect,
  hdrChanged,
  onHdrChange,
  load,
  refreshBadges,
  refreshHud,
  onDataSaverDisabled,
  subscribeRtcStats,
  copyQuality,
  getLatestRtcStats,
  scheduleHide,
  clearHideTimer,
  showToast,
  restoreStageFocus,
  canControl = () => true,
}) {
  installBarDrag(toolbar, clearHideTimer, scheduleHide, restoreStageFocus);
  const content = $('panelContent');
  let activeTrigger = null;
  let disposeStream = null;
  let disposeModes = () => {};
  let refreshStreamControl = null;
  let syncDataSaverUi = null;
  let syncOpenDisplayPanel = null;
  let refreshDisplayControl = null;
  let creatingVirtualDisplay = false;

  let update = null;
  const updateButton = $('updateButton');
  const busyUpdate = () => ['downloading', 'verifying', 'installing'].includes(update?.state);

  function applyUpdateButtonLabels() {
    const version = update?.available ? String(update.available) : '';
    if (version) {
      updateButton.title = t('update.availableTitle', { version });
      updateButton.setAttribute('aria-label', t('update.availableAria'));
    } else if (update?.state === 'error') {
      updateButton.title = t('update.failed');
      updateButton.setAttribute('aria-label', t('update.failed'));
    } else {
      updateButton.title = t('update.buttonAria');
      updateButton.setAttribute('aria-label', t('update.buttonAria'));
    }
  }

  function refreshUpdate(next) {
    update = next;
    const state = update?.state || 'available';
    updateButton.hidden = !update || !(update.available || ['available', 'downloading', 'verifying', 'installing', 'error'].includes(state));
    updateButton.dataset.state = state;
    updateButton.dataset.hasUpdate = update?.available ? 'true' : 'false';
    const pct = Math.round(Math.min(1, Math.max(0, Number(update?.progress) || 0)) * 100);
    updateButton.style.setProperty('--update-progress', state === 'downloading' ? pct : 30);
    applyUpdateButtonLabels();
    if (panel.open && activeTrigger === updateButton) {
      if (update) renderUpdate();
      else closePanel();
    }
  }

  function renderUpdate() {
    if (!update) return;
    content.replaceChildren();
    const card = el('div', null, 'updateCard');
    const header = el('div', null, 'updateHeader');
    header.append(el('span', t('update.panelTitle'), 'updateTitle'),
      el('span', update.available ? `v${update.available}` : '', 'updateVersion'));
    card.append(header);
    if (update.notes) card.append(el('div', update.notes, 'updateNotes'));
    if (busyUpdate()) {
      const wrap = el('div', null, 'updateProgressWrap');
      const track = el('div', null, 'updateProgressTrack');
      const fill = el('div', null, 'updateProgressFill');
      const pct = Math.round(Math.min(1, Math.max(0, Number(update.progress) || 0)) * 100);
      if (update.state === 'downloading') fill.style.transform = `scaleX(${pct / 100})`;
      else fill.classList.add('indeterminate');
      track.append(fill);
      wrap.append(track, el('div', t('update.' + update.state, { version: update.available, pct }), 'updateStatus'));
      card.append(wrap);
    }
    if (update.state === 'error') card.append(el('div', update.error ? localizeError(update.error) : t('update.failed'), 'updateError'));
    if (!busyUpdate()) {
      // Remote web updates are always notify-only, regardless of the host's
      // autoInstall flag. The only action is opening the release page.
      const releaseUrl = releaseUrlForUpdate(update);
      const button = el('button', t('update.viewRelease'), 'updatePrimary');
      button.disabled = !releaseUrl;
      if (releaseUrl) {
        button.onclick = () => {
          window.open(releaseUrl, '_blank', 'noopener,noreferrer');
        };
      }
      card.append(button);
    }
    content.append(card);
  }

  updateButton.onclick = () => {
    if (update && openPanel(t('update.panelTitle'), updateButton)) renderUpdate();
  };
  onLanguageChange(() => {
    if (update) applyUpdateButtonLabels();
  });

  function closePanel() {
    if (!panel.open) return;
    disposeModes();
    panel.close();
  }

  function openPanel(title, trigger, kind = '') {
    if (!getPrefs() || !getDisplay()) return false;
    if (panel.open && activeTrigger === trigger) {
      closePanel();
      return false;
    }
    if (activeTrigger) activeTrigger.setAttribute('aria-expanded', 'false');
    disposeStream?.();
    disposeStream = null;
    refreshStreamControl = null;
    input.releaseAll();
    disposeModes();
    syncDataSaverUi = null;
    syncOpenDisplayPanel = null;
    content.replaceChildren();
    if (kind) panel.dataset.kind = kind;
    else delete panel.dataset.kind;
    panel.setAttribute('aria-label', title);
    activeTrigger = trigger || null;
    if (activeTrigger) activeTrigger.setAttribute('aria-expanded', 'true');
    if (!panel.open) panel.show();
    clearHideTimer();
    return true;
  }

  panel.addEventListener('close', () => {
    if (panel.open) return;
    delete panel.dataset.kind;
    disposeModes();
    syncDataSaverUi = null;
    syncOpenDisplayPanel = null;
    refreshDisplayControl = null;
    refreshStreamControl = null;
    disposeStream?.();
    disposeStream = null;
    const trigger = activeTrigger;
    if (activeTrigger) {
      activeTrigger.setAttribute('aria-expanded', 'false');
      activeTrigger = null;
    }
    restoreStageFocus?.(panel);
    if (trigger) restoreStageFocus?.(trigger);
    scheduleHide();
  });
  document.addEventListener('pointerdown', (e) => {
    if (!panel.open) return;
    if (panel.contains(e.target) || toolbar.contains(e.target)) return;
    if (panel.querySelector('details[open]')) return;
    closePanel();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && panel.open) {
      e.preventDefault();
      closePanel();
    }
  });

  async function openDisplayPanel(trigger = $('displayButton')) {
    if (!openPanel(t('toolbar.display'), trigger, 'display')) return;
    const listBox = el('div', null, 'displaySection');
    content.append(listBox);

    const hostSnapshot = getHost();
    const clearDisplayError = () => listBox.querySelectorAll('.displayError').forEach((n) => n.remove());
    const showDisplayError = (msg) => {
      clearDisplayError();
      listBox.append(el('p', msg, 'sub displayError'));
    };

    const renderDisplayList = (hostData) => {
      const nodes = [];
      const activeDisplay = getDisplay();
      for (const d of hostData.displays || []) {
        const isCurrent = d.id === activeDisplay?.id;
        const row = el('div', null, 'displayRow' + (isCurrent ? ' active' : ''));
        const main = el('button', null, 'displayRowMain');
        main.type = 'button';
        main.disabled = isCurrent;
        if (isCurrent) main.setAttribute('aria-current', 'true');
        const info = el('span', null, 'rowInfo');
        info.append(
          el('span', d.name, 'rowTitle'),
          el('span', formatDisplayMeta(d), 'rowMeta'),
        );
        main.append(info);
        main.onclick = () => {
          if (d.id === getDisplay()?.id) return;
          closePanel();
          selectDisplay(d, true);
        };

        const actions = el('div', null, 'displayRowActions');
        if (d.isVirtual) {
          const remove = el('button', null, 'rowIconBtn danger');
          remove.type = 'button';
          remove.disabled = !canControl();
          remove.title = t('panel.removeVirtual');
          remove.setAttribute('aria-label', t('panel.removeVirtual'));
          remove.append(rowIconSvg('M4.5 4.5l7 7M11.5 4.5l-7 7'));
          remove.onclick = async () => {
            if (!canControl()) {
              showToast?.(t('control.denied'), 3000);
              return;
            }
            clearDisplayError();
            remove.disabled = true;
            const removalGeneration = getSelectionGeneration();
            try {
              await api('/api/displays/' + encodeURIComponent(d.id), 'DELETE');
              if (!isSelectionCurrent(removalGeneration)) return;
              closePanel();
              if (getDisplay()?.id === d.id) {
                const refreshed = await api('/api/status');
                if (!isSelectionCurrent(removalGeneration)) return;
                setHost(refreshed);
                const fallback = refreshed.displays.find((item) => item.primary) || refreshed.displays[0];
                if (fallback) await selectDisplay(fallback, true);
                else {
                  history.replaceState(null, '', '/');
                  await load();
                }
              }
            } catch (error) {
              remove.disabled = false;
              showDisplayError(error.message);
            }
          };
          actions.append(remove);
        }

        const link = el('a', null, 'rowIconBtn');
        link.href = '/display/' + encodeURIComponent(d.id);
        link.target = '_blank';
        link.rel = 'noopener';
        link.title = t('panel.openNewTab');
        link.setAttribute('aria-label', t('panel.openNamedNewTab', { name: d.name }));
        link.append(rowIconSvg('M5.5 4.5h6v6M11.5 4.5l-7 7'));
        actions.append(link);
        row.append(main, actions);
        nodes.push(row);
      }

      if (hostData.virtualDisplays !== false && !(hostData.displays || []).some((d) => d.isVirtual)) {
        const add = el('button', t('panel.addVirtualRow'), 'addVirtualRow');
        add.type = 'button';
        add.title = t('panel.addVirtualTitle');
        add.disabled = creatingVirtualDisplay || !canControl();
        add.onclick = async () => {
          if (creatingVirtualDisplay || !canControl()) {
            if (!canControl()) showToast?.(t('control.denied'), 3000);
            return;
          }
          clearDisplayError();
          creatingVirtualDisplay = true;
          add.disabled = true;
          const creationGeneration = beginSelection();
          closePanel();
          const driverHintTimer =
            hostData.platform === 'windows' && showToast
              ? setTimeout(() => {
                  if (isSelectionCurrent(creationGeneration)) showToast(t('panel.addingVirtualDriver'), 8000);
                }, 1000)
              : null;
          try {
            const created = await api('/api/displays', 'POST', viewerMatchTarget(hostData.platform, { virtual: true }));
            if (!isSelectionCurrent(creationGeneration)) return;
            await selectDisplay(created, true, creationGeneration);
          } catch (error) {
            if (!isSelectionCurrent(creationGeneration)) return;
            if (showToast) showToast(error.message, 5000);
            else showDisplayError(error.message);
          } finally {
            creatingVirtualDisplay = false;
            if (driverHintTimer) clearTimeout(driverHintTimer);
            const activeAdd = content.querySelector('.addVirtualRow');
            if (activeAdd) activeAdd.disabled = !canControl();
          }
        };
        nodes.push(add);
      }
      listBox.replaceChildren(...nodes);
    };

    // Render cached displays immediately on open.
    renderDisplayList(hostSnapshot);

    const showModes =
      hostSnapshot.displayModes !== false &&
      (hostSnapshot.platform !== 'linux' || Boolean(getDisplay()?.isVirtual));
    let modeHost = null;
    const geometryChanged = (a, b) =>
      !a || !b || a.width !== b.width || a.height !== b.height || a.pixelWidth !== b.pixelWidth || a.pixelHeight !== b.pixelHeight;
    const renderModeControls = (hostData) => {
      if (!modeHost || !showModes) return;
      disposeModes();
      modeHost.replaceChildren();
      const generation = getSelectionGeneration();
      const modeChanged = (updated, applied) => {
        const prevDisplay = getDisplay();
        if (!isSelectionCurrent(generation) || prevDisplay?.id !== updated.id) return;
        const resized = geometryChanged(prevDisplay, updated);
        const currentHost = getHost();
        if (currentHost?.displays) {
          setHost({
            ...currentHost,
            displays: currentHost.displays.map((d) => (d.id === updated.id ? updated : d)),
          });
        }
        setDisplay(updated);
        refreshBadges();
        if (!touchViewer && getPrefs() && (applied || resized)) zoom.setViewMode(getPrefs().view);
        if (listBox.isConnected) {
          const activeMeta = listBox.querySelector('.displayRow.active .rowMeta');
          if (activeMeta) activeMeta.textContent = formatDisplayMeta(updated);
        } else if (applied) {
          syncOpenDisplayPanel?.(updated);
        }
        if (!applied) return onHdrChange();
        const connState = getCurrent()?.pc?.connectionState;
        if (hdrChanged() || updated.reconnectRequired || !getCurrent()?.id || connState === 'failed' || connState === 'disconnected' || connState === 'closed') return connect();
      };
      if (hostData.platform === 'windows') {
        disposeModes = windowsDisplayModes(modeHost, getDisplay(), modeChanged, () => getCurrent()?.id, canControl);
      } else {
        disposeModes = displayModeControls(modeHost, getDisplay().id, modeChanged, hostData, () => getCurrent()?.id, canControl);
      }
    };
    syncOpenDisplayPanel = (updated) => {
      if (!listBox.isConnected || getDisplay()?.id !== updated.id) return;
      const activeMeta = listBox.querySelector('.displayRow.active .rowMeta');
      if (activeMeta) activeMeta.textContent = formatDisplayMeta(updated);
      if (!modeHost?.querySelector('fieldset:disabled')) renderModeControls(getHost());
    };
    refreshDisplayControl = () => {
      if (!panel.open || !listBox.isConnected) return;
      for (const button of listBox.querySelectorAll('.rowIconBtn.danger')) {
        button.disabled = !canControl();
      }
      const add = listBox.querySelector('.addVirtualRow');
      if (add) add.disabled = creatingVirtualDisplay || !canControl();
      disposeModes?.refresh?.();
    };
    if (!touchViewer || showModes) {
      content.append(el('div', null, 'panelDivider'));

      const controlsBox = el('div', null, 'controlsSection');
      content.append(controlsBox);
      if (!touchViewer) {
        segmentedField(
          controlsBox,
          t('panel.scale'),
          [
            ['fit', t('panel.fit')],
            ['actual', t('panel.actual')],
          ],
          zoom.viewMode,
          (mode) => {
            const prefs = getPrefs();
            if (!prefs || (prefs.view === mode && zoom.viewMode === mode)) return;
            prefs.view = mode;
            save();
            zoom.setViewMode(mode);
          },
        );
      }
      if (showModes) {
        modeHost = el('div', null, 'modeHost');
        controlsBox.append(modeHost);
        renderModeControls(hostSnapshot);
      }
    }
    const generation = getSelectionGeneration();
    const listSignature = (h) =>
      JSON.stringify([
        h.virtualDisplays !== false,
        (h.displays || []).map((d) => [d.id, d.name, d.width, d.height, d.pixelWidth, d.pixelHeight, Boolean(d.isVirtual), Boolean(d.canRestore)]),
      ]);
    const initialSignature = listSignature(hostSnapshot);

    const statusVersion = getDisplayModeVersion();
    let latestHost;
    try {
      latestHost = await api('/api/status');
      if (!isSelectionCurrent(generation) || !listBox.isConnected) return;
      if (statusVersion !== getDisplayModeVersion() || modeHost?.querySelector('fieldset:disabled')) return;
      setHost(latestHost);
    } catch (error) {
      if (listBox.isConnected) listBox.append(el('p', error.message, 'sub'));
      return;
    }
    const prevDisplay = getDisplay();
    if (!prevDisplay) return;
    const latestDisplay = (latestHost.displays || []).find((d) => d.id === prevDisplay.id);
    const resized = Boolean(latestDisplay && geometryChanged(prevDisplay, latestDisplay));
    const displayChanged =
      resized ||
      (latestDisplay &&
        (Boolean(latestDisplay.hdr) !== Boolean(prevDisplay.hdr) ||
          Boolean(latestDisplay.canRestore) !== Boolean(prevDisplay.canRestore) ||
          Boolean(latestDisplay.isVirtual) !== Boolean(prevDisplay.isVirtual)));
    if (displayChanged) {
      setDisplay(latestDisplay);
      onHdrChange();
      refreshBadges();
      if (!touchViewer && resized && getPrefs()) zoom.setViewMode(getPrefs().view);
    }
    if (listSignature(latestHost) !== initialSignature) {
      renderDisplayList(latestHost);
    }
    if (displayChanged) {
      renderModeControls(latestHost);
    }
  }
  $('displayButton').onclick = () => openDisplayPanel($('displayButton'));

  function updateLiveStream(payload, onSuccess) {
    const session = getCurrent();
    if (session) session.pendingFps = payload.fps;
    enqueueStreamUpdate(session, async () => {
      try {
        while (session?.switching) {
          await session.switching;
          if (getCurrent() !== session) return;
        }
        await applyLiveStream(payload, (cur) => {
          if (cur.pendingFps === payload.fps) cur.pendingFps = null;
          onSuccess?.(cur);
        });
      } finally {
        if (session && session.pendingFps === payload.fps) session.pendingFps = null;
      }
    });
  }

  async function applyLiveStream(payload, onSuccess) {
    const current = getCurrent();
    if (current?.id) {
      try {
        const sizeChanged = payload.updateMaxSize &&
          ((current.offerMaxSize?.maxWidth ?? 0) !== payload.maxWidth ||
           (current.offerMaxSize?.maxHeight ?? 0) !== payload.maxHeight);
        const res = await api('/api/sessions/' + encodeURIComponent(current.id) + '/stream', 'POST', payload);
        if (!sizeChanged || res?.maxSizeApplied === true) {
          if (getCurrent() === current) onSuccess?.(current);
          return;
        }
      } catch {
      }
    }
    if (current !== getCurrent()) return;
    connect();
  }

  function setDataSaver(enabled) {
    const currentPrefs = getPrefs();
    if (!currentPrefs) return;
    currentPrefs.dataSaver = Boolean(enabled);
    const mode = streamMode(currentPrefs);
    currentPrefs.fps = mode.fps;
    save();
    refreshBadges();
    syncDataSaverUi?.(currentPrefs.dataSaver);
    if (hdrChanged()) return connect();
    const nextMaxSize = resolveOfferMaxSize(touchViewer, getDisplay(), currentPrefs.dataSaver);
    updateLiveStream({
      ...mode,
      updateMaxSize: true,
      maxWidth: nextMaxSize?.maxWidth ?? 0,
      maxHeight: nextMaxSize?.maxHeight ?? 0,
    }, (session) => {
      session.offerMaxSize = nextMaxSize;
      session.fps = mode.fps;
      if (!enabled && !getPrefs()?.dataSaver) onDataSaverDisabled?.();
    });
  }

  $('qualityButton').onclick = () => {
    if (!openPanel(t('toolbar.stream'), $('qualityButton'))) return;
    const streamPanel = renderStreamPanel({
      panel,
      content,
      touchViewer,
      input,
      getHost,
      getPrefs,
      getSwapCtrlCmd,
      setSwapCtrlCmd,
      getCurrent,
      save,
      setDataSaver,
      refreshHud,
      subscribeRtcStats,
      copyQuality,
      getLatestRtcStats,
      closePanel,
      canControl,
    });
    syncDataSaverUi = streamPanel.syncDataSaverUi;
    disposeStream = streamPanel.dispose;
    refreshStreamControl = streamPanel.refreshControl;
  };

  return {
    closePanel,
    openDisplayPanel,
    refreshUpdate,
    setDataSaver,
    refreshControl: () => {
      refreshDisplayControl?.();
      refreshStreamControl?.();
    },
  };
}

function viewerName() {
  const ua = navigator.userAgent;
  const browser = /Edg/.test(ua) ? 'Edge' : /Firefox|FxiOS/.test(ua) ? 'Firefox' :
    /Chrome|CriOS/.test(ua) ? 'Chrome' : /Safari/.test(ua) ? 'Safari' : 'Web Viewer';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' :
    /Macintosh/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' :
    /CrOS/.test(ua) ? 'ChromeOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? browser + ' on ' + os : browser;
}

export function initConnectionAuth({ showConnection, getHost, load, getCurrent = () => null, getControlState = () => null }) {
  const authForm = $('authForm');
  const connection = $('connection');
  const unlockForm = $('unlockForm');
  const unlockInput = $('unlockInput');
  const unlockSubmit = $('unlockSubmit');
  const unlockHint = $('unlockHint');
  let unlockSubmitting = false;

  const liveUnlockSession = () => Boolean(getCurrent?.()?.id);
  const unlockWatchOnly = () => {
    if (!liveUnlockSession()) return false;
    const control = getControlState?.();
    return control?.mode === 'protocol' && control?.youControl === false;
  };
  function refreshUnlockControl() {
    if (unlockForm.hidden) return;
    const blocked = unlockWatchOnly();
    unlockInput.disabled = blocked;
    unlockSubmit.disabled = blocked || unlockSubmitting;
    if (unlockHint) {
      unlockHint.textContent = blocked ? t('control.takeControlToUnlock') : '';
      unlockHint.hidden = !blocked;
    }
  }
  const syncAuthViewport = () => {
    const vv = window.visualViewport;
    if (!vv || connection.hidden || (authForm.hidden && $('unlockForm').hidden)) {
      connection.style.removeProperty('--auth-lift');
      return;
    }
    const card = connection.querySelector('.connectionCard').getBoundingClientRect();
    const currentLift = parseFloat(connection.style.getPropertyValue('--auth-lift')) || 0;
    const top = vv.offsetTop + Math.max(8, (vv.height - card.height) / 2);
    const lift = top - card.top + currentLift;
    connection.style.setProperty('--auth-lift', lift + 'px');
  };
  window.addEventListener('resize', syncAuthViewport);
  window.visualViewport?.addEventListener('resize', syncAuthViewport);
  window.visualViewport?.addEventListener('scroll', syncAuthViewport);
  new MutationObserver(syncAuthViewport).observe(connection, {
    attributes: true, attributeFilter: ['hidden'], subtree: true,
  });
  const approvalStatus = $('approvalStatus');
  const approvalCodeWrap = $('approvalCodeWrap');
  const approvalCode = $('approvalCode');
  const approvalInstructions = $('approvalInstructions');
  const approvalRetry = $('approvalRetry');
  const approvalCancel = $('approvalCancel');
  let gate;
  let approvalController = null;
  let approvalRequest = '';
  let approvalCodeValue = '';
  let approvalTimer = 0;
  let expiryTimer = 0;
  let approvalText = { target: 'status', key: 'conn.approvalPending' };

  const clearApprovalTimers = () => {
    clearTimeout(approvalTimer);
    clearTimeout(expiryTimer);
    approvalTimer = 0;
    expiryTimer = 0;
  };
  const abortApproval = () => {
    clearApprovalTimers();
    approvalController?.abort();
    approvalController = null;
    approvalRequest = '';
  };
  const setApprovalCode = code => {
    approvalCodeValue = typeof code === 'string' ? code : '';
    approvalCode.textContent = approvalCodeValue;
    approvalCodeWrap.hidden = !approvalCodeValue;
  };
  const setApprovalControls = ({ instructions = true, retry = false, cancel = true } = {}) => {
    approvalInstructions.hidden = !instructions;
    approvalRetry.hidden = !retry;
    approvalCancel.hidden = !cancel;
  };
  const setApprovalText = (target, key) => {
    approvalText = { target, key };
    const el = target === 'error' ? $('authError') : approvalStatus;
    const other = target === 'error' ? approvalStatus : $('authError');
    el.dataset.i18n = key;
    el.textContent = t(key);
    el.hidden = false;
    other.hidden = true;
  };
  const renderApprovalText = () => {
    if (authForm.hidden) return;
    $('connectionTitle').textContent = t('conn.approvalTitle');
    const el = approvalText.target === 'error' ? $('authError') : approvalStatus;
    el.textContent = t(approvalText.key);
  };
  const showApprovalWaiting = (code = approvalCodeValue) => {
    setApprovalCode(code);
    setApprovalControls({ instructions: true, retry: false, cancel: true });
    setApprovalText('status', 'conn.approvalPending');
  };
  const showApprovalError = (key, { code = '', instructions = false, retry = true, cancel = false } = {}) => {
    setApprovalCode(code);
    setApprovalControls({ instructions, retry, cancel });
    setApprovalText('error', key);
  };
  const resetApprovalPanel = () => {
    approvalRequest = '';
    showApprovalWaiting('');
  };
  const wait = (ms, signal) => new Promise(resolve => {
    if (signal.aborted) return resolve(false);
    let timer = 0;
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
  const connect = signal => {
    if (signal.aborted) return;
    clearApprovalTimers();
    approvalController = null;
    showConnection(t('conn.connecting'));
    load();
  };
  onLanguageChange(() => {
    renderApprovalText();
    if (!$('unlockForm').hidden) $('connectionTitle').textContent = t('unlock.title');
  });
  const hideAuth = () => {
    abortApproval();
    gate?.abort();
    gate = null;
    authForm.hidden = true;
    $('authError').hidden = true;
    approvalStatus.hidden = false;
    setApprovalCode('');
    approvalRetry.hidden = true;
    approvalCancel.hidden = true;
    approvalInstructions.hidden = false;
  };
  const startApproval = async gateSignal => {
    abortApproval();
    const controller = new AbortController();
    approvalController = controller;
    const { signal } = controller;
    const onGateAbort = () => controller.abort();
    if (gateSignal.aborted) controller.abort();
    else {
      gateSignal.addEventListener('abort', onGateAbort, { once: true });
      signal.addEventListener('abort', () => gateSignal.removeEventListener('abort', onGateAbort), { once: true });
    }
    signal.addEventListener('abort', clearApprovalTimers, { once: true });
    const active = () => !signal.aborted && approvalController === controller;
    const post = (path, body) => fetch(path, {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const schedulePoll = delay => {
      clearTimeout(approvalTimer);
      approvalTimer = setTimeout(poll, delay);
    };
    const poll = async () => {
      if (!active() || !approvalRequest) return;
      let response;
      try {
        response = await post('/api/pair-result', { request: approvalRequest });
      } catch {
        if (active()) showApprovalError('conn.lost');
        return;
      }
      if (!active()) return;
      const outcome = approvalResultOutcome(response.status);
      if (outcome === 'approved') {
        clearApprovalTimers();
        approvalRequest = '';
        approvalController = null;
        setApprovalControls({ instructions: false, retry: false, cancel: false });
        setApprovalText('status', 'conn.approvalApproved');
        connect(gateSignal);
        return;
      }
      if (outcome === 'pending') {
        showApprovalWaiting();
        schedulePoll(APPROVAL_POLL_INTERVAL_MS);
        return;
      }
      if (outcome === 'limit') {
        setApprovalControls({ instructions: true, retry: false, cancel: true });
        setApprovalText('error', 'conn.approvalLimit');
        schedulePoll(approvalResultRetryDelayMs(response.headers.get('Retry-After')));
        return;
      }
      clearApprovalTimers();
      if (outcome === 'denied') showApprovalError('conn.approvalDenied');
      else if (outcome === 'expired') showApprovalError('conn.approvalExpired');
      else showApprovalError('conn.lost');
    };
    setApprovalControls({ instructions: true, retry: false, cancel: true });
    setApprovalText('status', 'conn.approvalPending');
    try {
      const info = await api('/api/auth-info', 'GET', undefined, { signal });
      if (!active()) return;
      if (!Array.isArray(info.methods) || !info.methods.includes('approval')) {
        showApprovalError('conn.approvalUnsupported');
        return;
      }
    } catch {
      if (active()) showApprovalError('conn.lost');
      return;
    }
    for (let attempt = 0; attempt < APPROVAL_REQUEST_MAX_ATTEMPTS; attempt += 1) {
      if (!active()) return;
      if (attempt > 0) showApprovalWaiting('');
      let response;
      try {
        response = await post('/api/pair-request', { name: viewerName(), platform: 'web' });
      } catch {
        if (active()) showApprovalError('conn.lost');
        return;
      }
      if (!active()) return;
      const outcome = approvalRequestOutcome(response.status);
      if (outcome === 'pending') {
        let data = {};
        try { data = await response.json(); } catch {}
        if (!active()) return;
        if (!data || typeof data.request !== 'string' || !data.request) {
          showApprovalError('conn.lost');
          return;
        }
        approvalRequest = data.request;
        showApprovalWaiting(typeof data.code === 'string' ? data.code : '');
        clearTimeout(expiryTimer);
        expiryTimer = setTimeout(() => {
          if (!active()) return;
          clearApprovalTimers();
          approvalRequest = '';
          showApprovalError('conn.approvalExpired');
        }, approvalExpiryMs(data.expiresIn));
        schedulePoll(APPROVAL_POLL_INTERVAL_MS);
        return;
      }
      if (outcome === 'denied') {
        showApprovalError('conn.approvalDenied');
        return;
      }
      if (outcome === 'limit') {
        if (attempt + 1 >= APPROVAL_REQUEST_MAX_ATTEMPTS) {
          showApprovalError('conn.tooManyAttempts');
          return;
        }
        setApprovalControls({ instructions: true, retry: false, cancel: true });
        setApprovalText('error', 'conn.approvalLimit');
        const retry = await wait(approvalRequestRetryDelayMs(response.headers.get('Retry-After')), signal);
        if (!retry || !active()) return;
        continue;
      }
      showApprovalError('conn.lost');
      return;
    }
  };
  const showAuth = () => {
    if (!authForm.hidden && gate && !gate.signal.aborted) return;
    showConnection(t('conn.approvalTitle'));
    gate = new AbortController();
    authForm.hidden = false;
    resetApprovalPanel();
    startApproval(gate.signal);
  };
  window.addEventListener('pagehide', () => {
    gate?.abort();
    abortApproval();
  });
  approvalRetry.onclick = () => {
    if (authForm.hidden) return;
    if (!gate || gate.signal.aborted) {
      showAuth();
      return;
    }
    resetApprovalPanel();
    startApproval(gate.signal);
  };
  approvalCancel.onclick = () => {
    if (authForm.hidden) return;
    hideAuth();
    showConnection(t('conn.failed'), true);
  };

  const showLocked = (canUnlock = getHost()?.canUnlock) => {
    if (!canUnlock) { showConnection(t('conn.sessionLocked'), true); return; }
    showConnection(t('unlock.title'));
    unlockForm.classList.remove('invalid');
    unlockInput.removeAttribute('aria-invalid');
    $('unlockError').hidden = true;
    unlockSubmitting = false;
    unlockForm.hidden = false;
    refreshUnlockControl();
    if (!unlockInput.disabled) setTimeout(() => unlockInput.focus(), 0);
  };
  unlockInput.oninput = () => {
    unlockForm.classList.remove('invalid');
    unlockInput.removeAttribute('aria-invalid');
    $('unlockError').hidden = true;
  };
  unlockForm.onsubmit = async event => {
    event.preventDefault();
    if (unlockSubmit.disabled) return;
    const liveSession = liveUnlockSession();
    if (liveSession && unlockWatchOnly()) {
      refreshUnlockControl();
      return;
    }
    const password = unlockInput.value;
    unlockInput.value = '';
    if (!password) return;
    unlockSubmitting = true;
    unlockSubmit.disabled = true;
    unlockInput.disabled = true;
    $('unlockError').hidden = true;
    try {
      // Locked host state without any live RTC session uses the approved
      // cookie-only pre-session unlock path. A live session keeps the normal
      // per-session credential and holder gate.
      await api('/api/unlock', 'POST', { password }, { includeSessionAuth: liveSession });
      showConnection(t('conn.connecting'));
      await load();
    } catch (error) {
      if (error.authRequired || error.status === 401 && !error.code) showAuth(true);
      else {
        unlockForm.classList.remove('invalid');
        void unlockForm.offsetWidth;
        unlockForm.classList.add('invalid');
        unlockInput.setAttribute('aria-invalid', 'true');
        const showMsg = error.status === 429 || error.code?.startsWith('unlock-') ||
          error.code === 'control-required' || error.code === 'viewer-reload-required' ||
          error.code === 'viewer-update-required';
        $('unlockError').textContent = showMsg ? error.message : '';
        $('unlockError').hidden = !showMsg;
      }
    } finally {
      unlockSubmitting = false;
      if (!unlockForm.hidden) refreshUnlockControl();
      else unlockSubmit.disabled = false;
      if (!unlockForm.hidden && !unlockInput.disabled) unlockInput.focus();
    }
  };
  return { showAuth, hideAuth, showLocked, refreshUnlockControl };
}
