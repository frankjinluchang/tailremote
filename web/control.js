// Viewer side of the fork.13 input-control protocol (see
// tmp/fork13-control-protocol.md). Control frames are exact 32-byte ASCII
// strings on the reliable `input` data channel; host messages are JSON text.

export const CONTROL_PROTOCOL_VERSION = 1;
export const CONTROL_FRAME_BYTES = 32;
export const CONTROL_LEGACY_TIMEOUT_MS = 1500;
export const CONTROL_FALLBACK_LABEL = 'Another viewer';
export const CONTROL_LABEL_MAX_SCALARS = 64;
export const CONTROL_LABEL_MAX_BYTES = 128;

function controlFrame(keyword) {
  if (keyword.length > CONTROL_FRAME_BYTES) throw new RangeError('control frame too long');
  return keyword + ' '.repeat(CONTROL_FRAME_BYTES - keyword.length);
}

export const CONTROL_HELLO_FRAME = controlFrame('input-control-hello');
export const CONTROL_TAKE_FRAME = controlFrame('input-control-take');
export const CONTROL_RELEASE_FRAME = controlFrame('input-control-release');

const FORBIDDEN_LABEL_RE = /[\u0000-\u0008\u000A-\u001F\u007F-\u009F]|\p{Cf}|[\u2028\u2029]/u;

// JSON strings can contain lone UTF-16 surrogates, which are not valid UTF-8.
// The host sanitizer requires strict UTF-8; mirror that for sanitized labels.
function isWellFormedUtf16(value) {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function utf8ScalarBytes(codePoint) {
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

export function sanitizeControlLabel(raw) {
  if (typeof raw !== 'string' || !isWellFormedUtf16(raw)) return CONTROL_FALLBACK_LABEL;
  if (FORBIDDEN_LABEL_RE.test(raw)) return CONTROL_FALLBACK_LABEL;
  // TAB is permitted whitespace and collapses with SPACE; other Cc scalars
  // were rejected above. Trim only U+0020 (not other Unicode spaces).
  let normalized = raw.replace(/[ \t]+/g, ' ').replace(/^ +| +$/g, '');
  if (!normalized) return CONTROL_FALLBACK_LABEL;
  let out = '';
  let scalars = 0;
  let bytes = 0;
  for (const scalar of normalized) {
    const codePoint = scalar.codePointAt(0);
    const size = utf8ScalarBytes(codePoint);
    if (scalars + 1 > CONTROL_LABEL_MAX_SCALARS || bytes + size > CONTROL_LABEL_MAX_BYTES) break;
    out += scalar;
    scalars += 1;
    bytes += size;
  }
  out = out.replace(/ +$/g, '');
  return out || CONTROL_FALLBACK_LABEL;
}

function isUint(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function parseControlMessage(text) {
  if (typeof text !== 'string') return null;
  let message;
  try {
    message = JSON.parse(text);
  } catch {
    return null;
  }
  if (!message || typeof message !== 'object' || Array.isArray(message)) return null;
  if (message.protocol !== CONTROL_PROTOCOL_VERSION) return null;
  if (message.type === 'input-control-state') {
    if (!isUint(message.epoch) || typeof message.youControl !== 'boolean') return null;
    if (!Object.prototype.hasOwnProperty.call(message, 'controller')) return null;
    let controller = null;
    if (message.controller !== null) {
      if (typeof message.controller !== 'object' || Array.isArray(message.controller)) return null;
      if (typeof message.controller.label !== 'string' || !isUint(message.controller.sinceMs)) return null;
      controller = {
        label: sanitizeControlLabel(message.controller.label),
        sinceMs: message.controller.sinceMs,
      };
    } else if (message.youControl) {
      // controller:null means the lease is free; a viewer cannot hold it then.
      return null;
    }
    return {
      type: 'state',
      protocol: CONTROL_PROTOCOL_VERSION,
      epoch: message.epoch,
      youControl: message.youControl,
      controller,
    };
  }
  if (message.type === 'input-control-denied') {
    if (message.action !== 'sas' && message.action !== 'release') return null;
    if (!isUint(message.epoch)) return null;
    return {
      type: 'denied',
      protocol: CONTROL_PROTOCOL_VERSION,
      action: message.action,
      epoch: message.epoch,
    };
  }
  return null;
}

export function createControlController({
  send,
  onChange,
  onDenied,
  setTimeoutFn = setTimeout,
  clearTimeoutFn = clearTimeout,
  legacyTimeoutMs = CONTROL_LEGACY_TIMEOUT_MS,
} = {}) {
  let mode = 'pending';
  let highestSeen = -1;
  let epoch = null;
  let youControl = false;
  let controller = null;
  let legacyTimer = null;
  let disposed = false;

  function snapshot() {
    return {
      mode,
      protocol: mode === 'protocol',
      canInput: mode !== 'protocol' || youControl,
      epoch,
      youControl,
      controller: controller ? { label: controller.label, sinceMs: controller.sinceMs } : null,
      highestSeen,
      legacyTimeoutMs,
    };
  }

  function emitChange() {
    if (disposed) return;
    try {
      onChange?.(snapshot());
    } catch {}
  }

  function sendFrame(frame) {
    if (disposed || typeof send !== 'function') return false;
    try {
      return send(frame) !== false;
    } catch {
      return false;
    }
  }

  function clearLegacyTimer() {
    if (legacyTimer === null) return;
    clearTimeoutFn(legacyTimer);
    legacyTimer = null;
  }

  function armLegacyTimer() {
    if (legacyTimer !== null || mode !== 'pending') return;
    legacyTimer = setTimeoutFn(() => {
      legacyTimer = null;
      if (disposed || mode !== 'pending') return;
      mode = 'legacy';
      emitChange();
    }, legacyTimeoutMs);
  }

  return {
    snapshot,
    canInput: () => snapshot().canInput,
    onChannelOpen() {
      if (disposed) return;
      // First control text is hello, then start the legacy clock at open.
      sendFrame(CONTROL_HELLO_FRAME);
      armLegacyTimer();
    },
    onRtcConnected() {
      if (disposed) return;
      sendFrame(CONTROL_HELLO_FRAME);
    },
    handleText(text) {
      if (disposed || mode === 'legacy') return null;
      const message = parseControlMessage(text);
      if (!message) return null;
      if (message.type === 'denied') {
        if (message.epoch < highestSeen) return null;
        try {
          onDenied?.({ action: message.action, epoch: message.epoch });
        } catch {}
        return message;
      }
      if (message.epoch < highestSeen) return null;
      highestSeen = message.epoch;
      mode = 'protocol';
      epoch = message.epoch;
      youControl = message.youControl;
      controller = message.controller;
      clearLegacyTimer();
      emitChange();
      return message;
    },
    take() {
      if (disposed || mode !== 'protocol') return false;
      return sendFrame(CONTROL_TAKE_FRAME);
    },
    release() {
      if (disposed || mode !== 'protocol') return false;
      return sendFrame(CONTROL_RELEASE_FRAME);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      clearLegacyTimer();
    },
  };
}

export function controlStatusView(state, translate) {
  const tr = typeof translate === 'function' ? translate : (key) => key;
  if (!state || state.mode === 'legacy') return null;
  if (state.mode === 'pending') {
    return { text: tr('control.connecting'), action: '', actionLabel: '' };
  }
  if (state.mode !== 'protocol') return null;
  if (state.youControl) {
    return {
      text: tr('control.youControl'),
      action: 'release',
      actionLabel: tr('control.release'),
    };
  }
  const rawLabel = state.controller?.label;
  const label = !rawLabel || rawLabel === CONTROL_FALLBACK_LABEL
    ? tr('control.anotherViewer')
    : rawLabel;
  if (state.controller) {
    return {
      text: tr('control.watchOnly', { label }),
      action: 'take',
      actionLabel: tr('control.take'),
    };
  }
  return {
    text: tr('control.noController'),
    action: 'take',
    actionLabel: tr('control.take'),
  };
}
