#!/usr/bin/env node
// Emulator-only UDP relay harness for the Android host P0 spike.
//
// Why this exists: the Android emulator is behind slirp NAT, so the host (where Chrome
// runs) cannot send UDP to the guest, and the guest's STUN checks reach the host only
// from a slirp-assigned host-side address. This relay gives both sides a fixed local
// endpoint:
//   guest  -> 10.0.2.2:<guestPort>  (slirp alias for host loopback)  -> relay socket A
//   browser -> 127.0.0.1:<browserPort>                               -> relay socket B
// The app rewrites the SDP for relay mode (see SessionManager.kt): the browser offer's
// candidates are replaced by 10.0.2.2:<guestPort>, and the answer candidate is rewritten
// to 127.0.0.1:<browserPort>. Both endpoints are learned from the first packet each side
// sends. This is a P0 test harness only; real devices use direct candidates.
//
// Usage: node udp-relay.mjs [guestPort=19556] [browserPort=19557] [logMs=5000]
import dgram from 'node:dgram';
import process from 'node:process';

const guestPort = Number.parseInt(process.argv[2] ?? '19556', 10);
const browserPort = Number.parseInt(process.argv[3] ?? '19557', 10);
const logMs = Number.parseInt(process.argv[4] ?? '5000', 10);

const log = (...parts) => console.log(new Date().toISOString(), ...parts);

if (!Number.isInteger(guestPort) || guestPort <= 0 || guestPort > 65535 ||
    !Number.isInteger(browserPort) || browserPort <= 0 || browserPort > 65535 ||
    guestPort === browserPort) {
  console.error('usage: udp-relay.mjs <guestPort> <browserPort> [logMs]');
  process.exit(2);
}

const sockA = dgram.createSocket('udp4'); // guest-facing (emulator alias 10.0.2.2)
const sockB = dgram.createSocket('udp4'); // browser-facing (127.0.0.1)

let guestEndpoint = null; // slirp host-side mapping of the guest UDP socket
let browserEndpoint = null; // Chrome's host UDP socket
const stats = {
  guestToBrowser: 0,
  browserToGuest: 0,
  droppedGuest: 0,
  droppedBrowser: 0,
  guestBytes: 0,
  browserBytes: 0,
};

function describe(endpoint) {
  return endpoint ? `${endpoint.address}:${endpoint.port}` : 'none';
}

sockA.on('message', (msg, rinfo) => {
  const fresh = !guestEndpoint;
  guestEndpoint = { address: rinfo.address, port: rinfo.port };
  if (fresh) log(`relay guest endpoint learned: ${describe(guestEndpoint)} (slirp mapping)`);
  stats.guestBytes += msg.length;
  if (browserEndpoint) {
    stats.guestToBrowser++;
    sockB.send(msg, browserEndpoint.port, browserEndpoint.address, (err) => {
      if (err) log(`relay B send error: ${err.message}`);
    });
  } else {
    stats.droppedGuest++;
  }
});

sockB.on('message', (msg, rinfo) => {
  const fresh = !browserEndpoint;
  browserEndpoint = { address: rinfo.address, port: rinfo.port };
  if (fresh) log(`relay browser endpoint learned: ${describe(browserEndpoint)}`);
  stats.browserBytes += msg.length;
  if (guestEndpoint) {
    stats.browserToGuest++;
    sockA.send(msg, guestEndpoint.port, guestEndpoint.address, (err) => {
      if (err) log(`relay A send error: ${err.message}`);
    });
  } else {
    stats.droppedBrowser++;
  }
});

for (const [name, sock] of [['A(guest)', sockA], ['B(browser)', sockB]]) {
  sock.on('error', (err) => {
    log(`relay socket ${name} error: ${err.message}`);
    try { sock.close(); } catch {}
  });
}

sockA.bind(guestPort, '127.0.0.1', () => {
  log(`relay socket A(guest) bound 127.0.0.1:${guestPort} (guest reaches it as 10.0.2.2:${guestPort})`);
});
sockB.bind(browserPort, '127.0.0.1', () => {
  log(`relay socket B(browser) bound 127.0.0.1:${browserPort}`);
});

const timer = setInterval(() => {
  log(
    `relay stats guest->browser=${stats.guestToBrowser} browser->guest=${stats.browserToGuest} ` +
    `droppedGuest=${stats.droppedGuest} droppedBrowser=${stats.droppedBrowser} ` +
    `guest=${describe(guestEndpoint)} browser=${describe(browserEndpoint)}`
  );
}, Number.isInteger(logMs) && logMs > 0 ? logMs : 5000);

function shutdown(sig) {
  log(`relay stopping (${sig}) stats=${JSON.stringify(stats)}`);
  clearInterval(timer);
  try { sockA.close(); } catch {}
  try { sockB.close(); } catch {}
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
log(`relay ready guestPort=${guestPort} browserPort=${browserPort} node=${process.version}`);
