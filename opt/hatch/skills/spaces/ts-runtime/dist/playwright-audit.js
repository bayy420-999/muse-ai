// @bun
// src/local-audit-transport.ts
var MAX_CAPTURE_RESPONSE_BYTES = 16 * 1024 * 1024;
var MAX_CAPTURE_REQUEST_BYTES = 1024 * 1024;
async function fulfillLocalAuditRequest(route, socket, url, auditSessionId, signal, onTransportFailure) {
  const request = route.request();
  try {
    const path = new URL(url).pathname;
    const relative = path.match(/^\/spaces\/v2\/hatch-audit-[a-f0-9-]+\/(.*)$/)?.[1];
    const method = request.method();
    const read = method === "GET" && relative !== undefined && (relative === "" || relative === "icon.jpg" || relative === "icon.png" || relative === "_viewer" || relative.startsWith("_viewer/") || relative.startsWith("assets/") || relative.startsWith("blobs/"));
    const action = method === "POST" && (relative === "actions" || relative === "actions_stream");
    const body = request.postDataBuffer();
    if (auditSessionId === null || !read && !action || body !== null && body.byteLength > MAX_CAPTURE_REQUEST_BYTES) {
      await route.abort("blockedbyclient");
      return;
    }
    const headers = new Headers({ "x-hatch-audit-session": auditSessionId });
    for (const name of ["accept", "content-type", "range"]) {
      const value = request.headers()[name];
      if (value !== undefined)
        headers.set(name, value);
    }
    const localUrl = new URL(url);
    localUrl.protocol = "http:";
    const response = await fetch(localUrl, {
      unix: socket,
      method,
      headers,
      body,
      redirect: "manual",
      signal
    }).catch((error) => {
      if (!signal.aborted)
        onTransportFailure?.();
      throw error;
    });
    const chunks = [];
    let size = 0;
    const reader = response.body?.getReader();
    if (reader) {
      try {
        while (true) {
          const { done, value } = await reader.read().catch((error) => {
            if (!signal.aborted)
              onTransportFailure?.();
            throw error;
          });
          if (done)
            break;
          size += value.byteLength;
          if (size > MAX_CAPTURE_RESPONSE_BYTES) {
            throw new Error("Artifact capture response exceeds the size limit");
          }
          chunks.push(value);
        }
      } finally {
        await reader.cancel();
      }
    }
    const responseHeaders = Object.fromEntries(response.headers.entries());
    for (const name of [
      "content-encoding",
      "content-length",
      "transfer-encoding"
    ]) {
      delete responseHeaders[name];
    }
    await route.fulfill({
      status: response.status,
      headers: responseHeaders,
      body: Buffer.concat(chunks)
    });
  } catch {
    await route.abort("failed").catch(() => {});
  }
}

// src/playwright-audit.ts
import { mkdir, writeFile } from "fs/promises";
import fs, { accessSync, constants as fsConstants, existsSync, lstatSync, statSync } from "fs";
import { createHash as createHash2 } from "crypto";
import { dirname, join as join3 } from "path";
import { fileURLToPath } from "url";
import { spawn } from "child_process";

// src/transport-ledger.ts
import { mkdtemp, rm } from "fs/promises";
import { createServer, connect as netConnect, isIP } from "net";
import { tmpdir } from "os";
import { join } from "path";
import { connect as tlsConnect } from "tls";
var MAX_TRANSPORT_ENTRIES = 256;
var MAX_TRANSPORT_HOST_CHARS = 255;
function newTransportLedgerState() {
  return { entries: new Map, overflow: 0, udp_attempts: 0 };
}
function recordTransportConnect(state, host, port, flags) {
  const boundedHost = host.toLowerCase().slice(0, MAX_TRANSPORT_HOST_CHARS);
  const key = `${boundedHost}:${port}`;
  const existing = state.entries.get(key);
  if (existing !== undefined) {
    existing.connects += 1;
    return existing;
  }
  if (state.entries.size >= MAX_TRANSPORT_ENTRIES) {
    state.overflow += 1;
    return null;
  }
  const entry = {
    host: boundedHost,
    port,
    connects: 1,
    bytes_up: 0,
    bytes_down: 0
  };
  if (flags.ipLiteral) {
    entry.ip_literal = true;
  }
  state.entries.set(key, entry);
  return entry;
}
function parseSocksGreeting(buf) {
  if (buf.length < 2) {
    return null;
  }
  if (buf[0] !== 5) {
    return null;
  }
  const nMethods = buf[1];
  if (nMethods === undefined || buf.length < 2 + nMethods) {
    return null;
  }
  return 2 + nMethods;
}
function parseSocksRequest(buf) {
  if (buf.length < 5) {
    return null;
  }
  if (buf[0] !== 5) {
    throw new Error("not a SOCKS5 request");
  }
  const cmd = buf[1];
  const atyp = buf[3];
  if (cmd === undefined || atyp === undefined) {
    return null;
  }
  let host;
  let portOffset;
  if (atyp === 1) {
    if (buf.length < 10) {
      return null;
    }
    host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
    portOffset = 8;
  } else if (atyp === 3) {
    const len = buf[4];
    if (len === undefined || buf.length < 5 + len + 2) {
      return null;
    }
    host = buf.subarray(5, 5 + len).toString("latin1");
    portOffset = 5 + len;
  } else if (atyp === 4) {
    if (buf.length < 22) {
      return null;
    }
    const parts = [];
    for (let i = 0;i < 8; i += 1) {
      parts.push(buf.readUInt16BE(4 + i * 2).toString(16));
    }
    host = parts.join(":");
    portOffset = 20;
  } else {
    throw new Error(`unsupported SOCKS address type ${atyp}`);
  }
  const port = buf.readUInt16BE(portOffset);
  return { cmd, host, port, atyp, consumed: portOffset + 2 };
}
function normalizeLedgerHost(host) {
  let h = host.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) {
    h = h.slice(1, -1);
  }
  if (!h.includes(":")) {
    return h;
  }
  const zone = h.indexOf("%");
  if (zone !== -1) {
    h = h.slice(0, zone);
  }
  const halves = h.split("::");
  if (halves.length > 2) {
    return h;
  }
  const first = halves[0] ?? "";
  const second = halves[1] ?? "";
  const head = first === "" ? [] : first.split(":");
  const tail = halves.length === 2 ? second === "" ? [] : second.split(":") : [];
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) {
    return h;
  }
  return groups.map((g) => String(parseInt(g, 16).toString(16))).join(":");
}
var DEFAULT_SCHEME_PORTS = {
  "https:": "443",
  "wss:": "443",
  "http:": "80",
  "ws:": "80"
};
function ledgerDestinationKey(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  const port = parsed.port.length > 0 ? parsed.port : DEFAULT_SCHEME_PORTS[parsed.protocol];
  if (port === undefined) {
    return null;
  }
  return `${normalizeLedgerHost(parsed.hostname)}:${port}`;
}
function parseClientHelloSni(buf) {
  try {
    if (buf.length < 5 || buf[0] !== 22) {
      return null;
    }
    const recordLen = buf.readUInt16BE(3);
    const record = buf.subarray(5, 5 + recordLen);
    if (record.length < 42 || record[0] !== 1) {
      return null;
    }
    let at = 4 + 2 + 32;
    const sessionIdLen = record[at];
    if (sessionIdLen === undefined) {
      return null;
    }
    at += 1 + sessionIdLen;
    const cipherLen = record.readUInt16BE(at);
    at += 2 + cipherLen;
    const compLen = record[at];
    if (compLen === undefined) {
      return null;
    }
    at += 1 + compLen;
    if (at + 2 > record.length) {
      return null;
    }
    const extTotal = record.readUInt16BE(at);
    at += 2;
    const extEnd = Math.min(at + extTotal, record.length);
    while (at + 4 <= extEnd) {
      const extType = record.readUInt16BE(at);
      const extLen = record.readUInt16BE(at + 2);
      at += 4;
      if (extType === 0) {
        if (extLen < 5 || at + extLen > record.length) {
          return null;
        }
        const nameLen = record.readUInt16BE(at + 3);
        if (5 + nameLen > extLen) {
          return null;
        }
        return record.subarray(at + 5, at + 5 + nameLen).toString("latin1");
      }
      at += extLen;
    }
    return null;
  } catch {
    return null;
  }
}
function unexplainedTransportHosts(state, explainedDestinations) {
  const unexplained = new Set;
  for (const entry of state.entries.values()) {
    const host = normalizeLedgerHost(entry.host);
    if (explainedDestinations.has(`${host}:${entry.port}`)) {
      continue;
    }
    unexplained.add(`${host.includes(":") ? `[${host}]` : host}:${entry.port}`);
  }
  return [...unexplained].sort();
}
var SOCKS_REPLY_OK = Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
var SOCKS_REPLY_REFUSED = Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
var SOCKS_REPLY_CMD_UNSUPPORTED = Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
function parseUpstream(upstreamProxyUrl) {
  if (upstreamProxyUrl === null) {
    return null;
  }
  const url = new URL(upstreamProxyUrl);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`unsupported upstream proxy protocol: ${url.protocol}`);
  }
  const tls = url.protocol === "https:";
  return {
    host: url.hostname.replace(/^\[/, "").replace(/\]$/, ""),
    port: url.port.length > 0 ? Number(url.port) : tls ? 443 : 80,
    tls
  };
}
function dialUpstream(upstream, host, port, authHeader) {
  return new Promise((resolve, reject) => {
    if (upstream === null) {
      const direct = netConnect(port, host);
      direct.once("connect", () => resolve(direct));
      direct.once("error", reject);
      return;
    }
    const socket = upstream.tls ? tlsConnect({
      host: upstream.host,
      port: upstream.port,
      servername: isIP(upstream.host) ? undefined : upstream.host
    }) : netConnect(upstream.port, upstream.host);
    const readyEvent = upstream.tls ? "secureConnect" : "connect";
    socket.once("error", reject);
    socket.once(readyEvent, () => {
      const authLine = authHeader !== null ? `Proxy-Authorization: ${authHeader}\r
` : "";
      socket.write(`CONNECT ${host}:${port} HTTP/1.1\r
Host: ${host}:${port}\r
${authLine}\r
`);
      let buffer = Buffer.alloc(0);
      const onData = (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        const headerEnd = buffer.indexOf(`\r
\r
`);
        if (headerEnd === -1) {
          if (buffer.length > 16384) {
            socket.removeListener("data", onData);
            socket.destroy();
            reject(new Error("oversized upstream CONNECT response"));
          }
          return;
        }
        socket.removeListener("data", onData);
        const statusLine = buffer.subarray(0, buffer.indexOf(`\r
`)).toString("latin1");
        if (!/^HTTP\/1\.[01] 200/.test(statusLine)) {
          socket.destroy();
          reject(new Error(`upstream CONNECT refused: ${statusLine.slice(0, 80)}`));
          return;
        }
        const leftover = buffer.subarray(headerEnd + 4);
        if (leftover.length > 0) {
          socket.unshift(leftover);
        }
        resolve(socket);
      };
      socket.on("data", onData);
    });
  });
}
async function startTransportLedger(upstreamProxyUrl, options) {
  const upstream = parseUpstream(upstreamProxyUrl);
  const allowedDestinations = options?.allowedDestinations ?? null;
  const upstreamProxyAuthHeader = options?.upstreamProxyAuthHeader ?? null;
  if (upstreamProxyAuthHeader !== null && allowedDestinations === null) {
    throw new Error("credentialed transport ledger requires allowed destinations");
  }
  const state = newTransportLedgerState();
  const sockets = new Set;
  const server = createServer((client) => {
    sockets.add(client);
    let phase = "greeting";
    let buffer = Buffer.alloc(0);
    client.on("error", () => client.destroy());
    client.on("close", () => sockets.delete(client));
    client.on("data", (chunk) => {
      if (phase === "tunnel") {
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      if (phase === "greeting") {
        const consumed = parseSocksGreeting(buffer);
        if (consumed === null) {
          if (buffer.length > 512) {
            client.destroy();
          }
          return;
        }
        client.write(Buffer.from([5, 0]));
        buffer = buffer.subarray(consumed);
        phase = "request";
      }
      if (phase === "request") {
        let request;
        try {
          request = parseSocksRequest(buffer);
        } catch {
          client.end(SOCKS_REPLY_REFUSED);
          return;
        }
        if (request === null) {
          if (buffer.length > 4096) {
            client.destroy();
          }
          return;
        }
        buffer = buffer.subarray(request.consumed);
        if (request.cmd !== 1) {
          state.udp_attempts += 1;
          client.end(SOCKS_REPLY_CMD_UNSUPPORTED);
          return;
        }
        phase = "tunnel";
        const entry = recordTransportConnect(state, request.host, request.port, {
          ipLiteral: request.atyp !== 3
        });
        if (allowedDestinations !== null && !allowedDestinations.has(`${normalizeLedgerHost(request.host)}:${request.port}`)) {
          if (entry !== null) {
            entry.policy_denied = true;
          }
          client.end(SOCKS_REPLY_REFUSED);
          return;
        }
        client.pause();
        dialUpstream(upstream, request.host, request.port, upstreamProxyAuthHeader).then((remote) => {
          sockets.add(remote);
          remote.on("close", () => sockets.delete(remote));
          client.write(SOCKS_REPLY_OK);
          let sawFirst = false;
          client.on("data", (data) => {
            if (entry !== null) {
              entry.bytes_up += data.length;
              if (!sawFirst) {
                sawFirst = true;
                const sni = parseClientHelloSni(data);
                if (sni !== null && request !== null && request.atyp === 3 && sni.toLowerCase() !== request.host.toLowerCase()) {
                  entry.sni_mismatch = true;
                }
              }
            }
          });
          remote.on("data", (data) => {
            if (entry !== null) {
              entry.bytes_down += data.length;
            }
          });
          if (buffer.length > 0) {
            client.unshift(buffer);
            buffer = Buffer.alloc(0);
          }
          client.pipe(remote);
          remote.pipe(client);
          const teardown = () => {
            client.destroy();
            remote.destroy();
          };
          client.on("close", teardown);
          remote.on("close", teardown);
          remote.on("error", teardown);
          client.resume();
        }).catch(() => {
          if (entry !== null) {
            entry.denied = true;
          }
          try {
            client.end(SOCKS_REPLY_REFUSED);
          } catch {}
        });
      }
    });
  });
  const socketDir = options?.unixSocket ? await mkdtemp(join(tmpdir(), "hatch-ledger-")) : null;
  const socketPath = socketDir === null ? null : join(socketDir, "ledger.sock");
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      if (socketPath === null) {
        server.listen(0, "127.0.0.1", () => resolve());
      } else {
        server.listen(socketPath, () => resolve());
      }
    });
  } catch (err) {
    if (socketDir !== null)
      await rm(socketDir, { recursive: true, force: true });
    throw err;
  }
  const address = server.address();
  let chromiumProxy;
  if (socketPath !== null) {
    chromiumProxy = `socks5:${socketPath}`;
  } else if (address === null || typeof address === "string") {
    throw new Error("transport ledger failed to bind");
  } else {
    chromiumProxy = `socks5://127.0.0.1:${address.port}`;
  }
  return {
    server: chromiumProxy,
    state,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) {
        socket.destroy();
      }
      server.close(() => {
        if (socketDir === null) {
          resolve();
          return;
        }
        rm(socketDir, { recursive: true, force: true }).then(() => resolve(), () => resolve());
      });
    })
  };
}

// src/probe-ui-observe.ts
var NODE_SELECTOR = [
  "button",
  "a[href]",
  "input",
  "select",
  "textarea",
  "summary",
  "[role]",
  "[onclick]",
  "[contenteditable='true']",
  "h1",
  "h2",
  "h3",
  "li",
  "td",
  "th"
].join(",");
var OBSERVE_ATTR = "data-hatch-obs";
var TAP_PLACE_ATTR = "data-hatch-tap-place";
var INTERACTIVE_TAGS = new Set([
  "button",
  "a",
  "input",
  "select",
  "textarea",
  "summary"
]);
var INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "checkbox",
  "radio",
  "switch",
  "tab",
  "menuitem",
  "combobox",
  "textbox",
  "slider",
  "option"
]);
var SETTLE_POLL_INTERVAL_MS = 100;
var SETTLE_STABLE_POLLS = 2;
var MAX_OBSERVE_NODES = 120;
var MAX_CLIP_SCAN = 4000;
var CLIP_MIN_PX = 3;
var ONE_SCREEN_SLACK_PX = 83;
var MIN_TAP_PX = 44;
var PHONE_BAR_ATTR = "data-hatch-phone-bar";
function observeWalkScript(selector, attr, maxNodes, tapConfirm = false) {
  return `(() => {
  // Clear the previous walk's numbering FIRST.
  //
  // The attribute is how \`act\` addresses a node, and it is set only on the
  // elements a walk emits. An element that was node 13 last walk and drops out of
  // this one \u2014 scrolled away, covered by a modal, unmounted-but-reused \u2014 keeps
  // \`13\`, so when this walk gives 13 to something else the locator matches two
  // elements and the act fails \`stale_node\`. That is the strict-mode ambiguity
  // this probe exists to remove, reintroduced by its own bookkeeping: in
  // production it cost 4 of one run's 14 batch calls, one of them abandoning a
  // 12-step flow at step 1.
  for (const stale of Array.from(document.querySelectorAll("[" + ${JSON.stringify(attr)} + "]"))) {
    stale.removeAttribute(${JSON.stringify(attr)});
  }
  const els = Array.from(document.querySelectorAll(${JSON.stringify(selector)}));
  const interactiveTags = new Set(${JSON.stringify([...INTERACTIVE_TAGS])});
  const interactiveRoles = new Set(${JSON.stringify([...INTERACTIVE_ROLES])});
  const out = [];
  const unreachable = [];
  // The element of each entry of unreachable, in the same order.
  const reportedEls = [];
  let needsInnerScroll = 0;
  let interactive = 0;
  let candidates = 0;

  const label = (el) => {
    const n = (
      el.getAttribute("aria-label") ||
      el.getAttribute("placeholder") ||
      el.getAttribute("title") ||
      (el.textContent || "")
    ).replace(/\\s+/g, " ").trim().slice(0, 80);
    return n || el.tagName.toLowerCase();
  };
  const brief = (el) => {
    if (el === null) return "unknown";
    const cls = (el.getAttribute("class") || "").split(/\\s+/).slice(0, 3).join(".");
    return el.tagName.toLowerCase() + (cls ? "." + cls : "");
  };
  // Effective, not own. getComputedStyle(el).opacity is the element's OWN
  // opacity: a child of an opacity-0 ancestor computes 1, and elementFromPoint
  // happily hits a fully transparent element. Checking only the element made the
  // walk report an 'opacity-0 group-hover:opacity-100' delete button as visible
  // AND interactive at 390px, manufacturing confidence about a control a phone
  // user cannot see.
  // aria-hidden / inert is the platform's own "not currently available" marker.
  // A closed off-canvas drawer sits outside the body's clip, so without this it
  // reports every one of its buttons as clipped_off on every audit.
  const inUnavailableSubtree = (el) => {
    for (let n = el; n !== null && n !== document.documentElement; n = n.parentElement) {
      if (n.getAttribute("aria-hidden") === "true") return true;
      if (n.hasAttribute("inert")) return true;
    }
    return false;
  };
  // An open dialog legitimately covers the page. Treating that as a defect would
  // flag every background control whenever an audit lands with a modal open.
  const isModalOverlay = (el) => {
    for (let n = el; n !== null && n !== document.documentElement; n = n.parentElement) {
      const role = n.getAttribute("role");
      if (role === "dialog" || role === "alertdialog") return true;
      if (n.getAttribute("aria-modal") === "true") return true;
      const b = n.getBoundingClientRect();
      const covers = (b.width * b.height) / Math.max(window.innerWidth * window.innerHeight, 1);
      const pos = getComputedStyle(n).position;
      if (covers > 0.6 && (pos === "fixed" || pos === "absolute")) return true;
    }
    return false;
  };
  const effectivelyInvisible = (el) => {
    for (let n = el; n !== null && n !== document.documentElement; n = n.parentElement) {
      const s = getComputedStyle(n);
      if (s.visibility === "hidden" || s.display === "none") return true;
      if (Number(s.opacity) === 0) return true;
    }
    return false;
  };
  // The nearest ancestor that clips or scrolls, and whether it can reach the rect.
  const clipStatus = (el, r) => {
    const area = Math.max(r.width * r.height, 1);
    for (let n = el.parentElement; n !== null && n !== document.documentElement; n = n.parentElement) {
      const s = getComputedStyle(n);
      const ox = s.overflowX, oy = s.overflowY;
      const clipsX = ox === "hidden" || ox === "clip" || ox === "auto" || ox === "scroll";
      const clipsY = oy === "hidden" || oy === "clip" || oy === "auto" || oy === "scroll";
      if (!clipsX && !clipsY) continue;
      const b = n.getBoundingClientRect();
      // Fraction of the control the scrollport hides. A sliver left showing is as
      // unusable as none; a 2px trim is not a defect, so require most of it gone.
      const vw = Math.max(0, Math.min(r.right, b.right) - Math.max(r.left, b.left));
      const vh = Math.max(0, Math.min(r.bottom, b.bottom) - Math.max(r.top, b.top));
      const hiddenFrac = 1 - (vw * vh) / area;
      if (hiddenFrac < 0.5) return null;
      const offX = r.right > b.right || r.left < b.left;
      const offY = r.bottom > b.bottom || r.top < b.top;
      const scrollableX = (ox === "auto" || ox === "scroll") && n.scrollWidth > n.clientWidth + 1;
      const scrollableY = (oy === "auto" || oy === "scroll") && n.scrollHeight > n.clientHeight + 1;
      // A carousel the user can swipe to is not a defect; overflow hidden, or a
      // scrollport with no scroll range in the offending axis, is.
      if ((offX && scrollableX) || (offY && scrollableY)) {
        return { reachable: true, by: brief(n), px: 0 };
      }
      const px = Math.round(Math.max(
        r.right - b.right, b.left - r.left, r.bottom - b.bottom, b.top - r.top, 1));
      return { reachable: false, by: brief(n), px };
    }
    return null;
  };
  const probes = [[0.5, 0.5], [0.25, 0.5], [0.75, 0.5], [0.5, 0.25], [0.5, 0.75]];
  // Asked only with tapConfirm (the phone audit's last walk): would a tap
  // operate a control the rules below report? They judge a control where it
  // stands when the page loads, which reports controls a user operates fine: a
  // checkbox, radio, file or colour input hidden on purpose and operated
  // through its <label>, and a control under a pinned bar until the user
  // scrolls. Each place a user could tap for the control (its labels, then its
  // own box) is scrolled to the middle of the screen and tested there. The
  // page is left scrolled.
  const tapConfirm = ${JSON.stringify(tapConfirm)};
  // Inside a label these take the tap for themselves: HTML's interactive
  // content, and what holds a document of its own.
  const takesTap = "a[href],audio[controls],button,details,embed,iframe,img[usemap]," +
    "input:not([type=hidden]),label,object,select,textarea,video[controls]";
  // The next box up as the page is laid out: through slots and shadow hosts.
  const up = (n) => n.assignedSlot || n.parentElement || n.getRootNode().host;
  // True when a tap at (x, y) goes to el: it lands in el, or on a label that
  // passes it on to el.
  const tapGoesTo = (el, x, y) => {
    // What the tap lands on, through the shadow trees the page left open, and
    // everything that holds it, innermost first.
    let hit = document.elementFromPoint(x, y);
    while (hit && hit.shadowRoot) {
      const inner = hit.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === hit) break;
      hit = inner;
    }
    const chain = [];
    for (let n = hit; n; n = up(n)) chain.push(n);
    if (chain.includes(el)) return true;
    // Only for these input types is one tap on the label the whole operation.
    const byLabel = el.localName === "input" && ["checkbox", "radio", "file", "color"].includes(el.type);
    const at = chain.findIndex((n) => n.localName === "label");
    if (!byLabel || at < 0 || chain[at].control !== el) return false;
    // Between the tap and the label, interactive content takes the tap for
    // itself, and a custom element with no open shadow tree may hold a closed one.
    return !chain.slice(0, at).some((n) => n.matches(takesTap) || (n.localName.includes("-") && !n.shadowRoot));
  };
  // True when a finger cannot scroll n along the axis ("X" or "Y"): overflow
  // hidden or clip. The root scrolls as the page, with the body's overflow
  // when it sets none of its own.
  const fingerLocked = (n, axis) => {
    const own = getComputedStyle(n)["overflow" + axis];
    const overflow = n === document.documentElement && own === "visible"
      ? getComputedStyle(document.body)["overflow" + axis]
      : own;
    return overflow === "hidden" || overflow === "clip";
  };
  // The place where a tap operates el, if there is one.
  const tapPlace = (el) => {
    if (el.matches(":disabled")) return undefined;
    const sized = (n) => {
      const r = n.getBoundingClientRect();
      return r.width >= 10 && r.height >= 10;
    };
    // A label without a box of its own (display: contents) is tapped on what it holds.
    const faces = Array.from(el.labels || []).map((l) =>
      sized(l) ? l : Array.from(l.querySelectorAll("*")).find((d) => d !== el && sized(d)));
    return [...faces, el].find((place) => {
      // Nothing is drawn there for a user to tap, or it is smaller than a
      // finger aims at.
      if (place === undefined || effectivelyInvisible(place) || !sized(place)) return false;
      // The browser scrolls the place to the middle of the screen. It also
      // scrolls what a finger cannot, so that is put back. A finger pans a box
      // only where touch-action leaves that direction to it on every box
      // around the place, up to that one. The place's own touch-action does
      // not count, because a swipe can start beside it.
      const held = [];
      for (let n = up(place); n; n = up(n)) held.push([n, n.scrollLeft, n.scrollTop]);
      place.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      const pans = (n, axes) =>
        new RegExp("^(auto|manipulation)$|pan-(" + axes + ")").test(getComputedStyle(n).touchAction);
      let [panX, panY] = [true, true];
      for (const [n, left, top] of held) {
        panX = panX && pans(n, "x|left|right");
        panY = panY && pans(n, "y|up|down");
        n.scrollTo({
          left: panX && !fingerLocked(n, "X") ? n.scrollLeft : left,
          top: panY && !fingerLocked(n, "Y") ? n.scrollTop : top,
          behavior: "instant",
        });
      }
      // The walk's own five points; a majority must take the tap.
      const r = place.getBoundingClientRect();
      return probes.filter(([fx, fy]) => tapGoesTo(el, r.x + r.width * fx, r.y + r.height * fy)).length >= 3;
    });
  };
  const phoneBar = document.querySelector("[" + ${JSON.stringify(PHONE_BAR_ATTR)} + "]");
  const docScroller = document.scrollingElement || document.documentElement;
  const docScrolls = () => docScroller.scrollHeight > window.innerHeight + 1;
  const scrollsY = (n) => {
    const s = getComputedStyle(n);
    return (s.overflowY === "auto" || s.overflowY === "scroll") && n.scrollHeight > n.clientHeight + 1;
  };
  const pins = (s) => s.position === "fixed" || (s.position === "sticky" && s.bottom !== "auto");
  // A fixed element as tall as the screen is the page's own frame (the SDK
  // root is one), so what it holds scrolls or ends with the page.
  const pinnedToViewport = (el) => {
    for (let n = el; n !== null && n !== document.documentElement; n = n.parentElement) {
      if (n !== el && scrollsY(n)) return false;
      if (pins(getComputedStyle(n)) && n.getBoundingClientRect().height < window.innerHeight * 0.6) {
        return true;
      }
    }
    return false;
  };
  // Measured on text, controls and media, not boxes: the SDK root pads its
  // bottom, and a min-h-screen wrapper fills the screen with nothing in it.
  const contentBottoms = new Map();
  const contentBottom = (scroller) => {
    const known = contentBottoms.get(scroller);
    if (known !== undefined) return known;
    const start = scroller === docScroller ? document.body : scroller;
    let bottom = -Infinity;
    let scanned = 0;
    const consider = (b) => { if (b.width > 0 && b.height > 0) bottom = Math.max(bottom, b.bottom); };
    const walker = document.createTreeWalker(start, NodeFilter.SHOW_ELEMENT, {
      acceptNode: (n) => {
        if (n === phoneBar) return NodeFilter.FILTER_REJECT;
        const s = getComputedStyle(n);
        if (s.display === "none" || s.visibility === "hidden" || pins(s)) return NodeFilter.FILTER_REJECT;
        if (n !== start && scrollsY(n)) {
          consider(n.getBoundingClientRect());
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });
    for (let n = walker.nextNode(); n !== null && scanned < ${MAX_CLIP_SCAN}; n = walker.nextNode()) {
      scanned += 1;
      const tag = n.tagName.toLowerCase();
      const own = Array.from(n.childNodes).some(
        (c) => c.nodeType === 3 && (c.textContent || "").trim().length > 0,
      );
      if (own || interactiveTags.has(tag) || ["img", "svg", "canvas", "video", "iframe"].includes(tag)) {
        consider(n.getBoundingClientRect());
      }
    }
    contentBottoms.set(scroller, bottom);
    return bottom;
  };
  const phoneBarCase = (el) => {
    if (pinnedToViewport(el)) return "pinned";
    let scroller = null;
    for (let n = el.parentElement; n !== null && n !== document.documentElement; n = n.parentElement) {
      if (scrollsY(n)) { scroller = n; break; }
    }
    if (scroller === null && docScrolls()) scroller = docScroller;
    if (scroller === null) return "one_screen";
    const visibleBottom = scroller === docScroller
      ? window.innerHeight
      : Math.min(scroller.getBoundingClientRect().bottom, window.innerHeight);
    return contentBottom(scroller) <= visibleBottom + ${ONE_SCREEN_SLACK_PX} ? "one_screen" : null;
  };
  for (const el of els) {
    // Chromium still returns boxes for content it does not render: the body of
    // a closed <details>, a hidden="until-found" panel, content-visibility: hidden.
    if (!el.checkVisibility()) continue;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) continue;
    if (r.bottom < 0 || r.top > window.innerHeight * 3) continue;
    const cs = getComputedStyle(el);
    if (cs.display === "none") continue;
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute("role");
    const isInteractive =
      interactiveTags.has(tag) ||
      (role !== null && interactiveRoles.has(role)) ||
      el.hasAttribute("onclick") ||
      el.getAttribute("contenteditable") === "true";

    // Classify why a control is unusable rather than dropping it silently. A
    // dropped node tells the model nothing; "this button is under your fixed
    // FAB" tells it what to fix.
    // Not a defect and not a node: the author has marked this subtree
    // unavailable, so neither report it nor offer it as an act target.
    if (inUnavailableSubtree(el)) continue;
    if (effectivelyInvisible(el)) {
      if (isInteractive && unreachable.length < 25) {
        reportedEls.push(el);
        unreachable.push({ name: label(el), tag, reason: "invisible",
          bbox: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)] });
      }
      continue;
    }
    const clip = clipStatus(el, r);
    // A control the page's scroller cuts off at the bottom of the screen is
    // reachable by scrolling, but what shows of it can sit under the bar at
    // rest: test it for the bar before counting it reachable.
    const barFirst = clip !== null && clip.reachable && phoneBar !== null &&
      r.top < window.innerHeight && r.bottom > window.innerHeight &&
      r.left >= -1 && r.right <= window.innerWidth + 1;
    if (clip !== null && !barFirst) {
      if (clip.reachable) {
        needsInnerScroll += 1;
      } else if (isInteractive && unreachable.length < 25) {
        reportedEls.push(el);
        unreachable.push({ name: label(el), tag, reason: "clipped_off",
          clipped_by: clip.by, overflow_px: clip.px,
          bbox: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)] });
      }
      continue;
    }
    let hit = true;
    let occluder = null;
    let underBar = false;
    // A control running off the bottom of the screen is tested for the bar
    // only, which covers whatever part of it shows.
    const offBottom = phoneBar !== null && r.top < window.innerHeight && r.bottom > window.innerHeight;
    if (r.top >= 0 && (r.bottom <= window.innerHeight || offBottom)) {
      // Five samples, not one. The shipped defect was a fixed FAB shearing the
      // primary CTA: part covered, centre clear, invisible to a centre-only test.
      let covered = 0;
      let barCovered = 0;
      let modal = false;
      for (const [fx, fy] of probes) {
        const px = Math.min(Math.max(r.x + r.width * fx, 1), window.innerWidth - 1);
        const py = Math.min(Math.max(r.y + r.height * fy, 1), window.innerHeight - 1);
        const at = document.elementFromPoint(px, py);
        if (at === null || el.contains(at) || at.contains(el)) continue;
        if (phoneBar !== null && phoneBar.contains(at)) { barCovered += 1; continue; }
        if (modal) continue;
        if (isModalOverlay(at)) { modal = true; covered = 0; occluder = null; continue; }
        covered += 1;
        if (occluder === null) occluder = at;
      }
      // A majority covered is substantial; a clipped edge is not a defect.
      underBar = barCovered >= 3;
      // Off the bottom of the screen, what counts is how much of the control
      // shows above the bar to tap, not how much of its full box is below it.
      if (offBottom && underBar) underBar = phoneBar.getBoundingClientRect().top - r.top < ${MIN_TAP_PX};
      hit = covered < 3 && !underBar;
      if (offBottom && !underBar) hit = true;
      if (hit || underBar) occluder = null;
    }
    const barCase = !hit && underBar ? phoneBarCase(el) : null;
    if (underBar && barCase === null) hit = true;
    if (!hit) {
      if (isInteractive && unreachable.length < 25) {
        reportedEls.push(el);
        unreachable.push({ name: label(el), tag, reason: "occluded",
          occluder: barCase !== null ? phoneBar.getAttribute(${JSON.stringify(PHONE_BAR_ATTR)}) : brief(occluder),
          ...(barCase !== null ? { phone_bar: barCase } : {}),
          bbox: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)] });
      }
      continue;
    }
    if (barFirst) {
      needsInnerScroll += 1;
      continue;
    }
    candidates += 1;
    if (isInteractive) interactive += 1;
    if (out.length >= ${maxNodes}) continue;
    const name = (
      el.getAttribute("aria-label") ||
      el.getAttribute("placeholder") ||
      el.getAttribute("title") ||
      (el.textContent || "")
    ).replace(/\\s+/g, " ").trim().slice(0, 80);
    const i = out.length + 1;
    el.setAttribute(${JSON.stringify(attr)}, String(i));
    out.push({
      i,
      role,
      name,
      tag,
      bbox: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)],
      enabled: !(el.disabled === true || el.getAttribute("aria-disabled") === "true"),
      interactive: isInteractive,
      ...(el.getAttribute("contenteditable") === "true" ? { editable: true } : {}),
    });
  }
  // Second pass, wider scope: clipping lives on text-bearing spans, paragraphs
  // and table cells, which are not act targets and so are absent from the list
  // above. Every visual defect these audits historically missed was this shape \u2014
  // a column truncated to "DA AP", a badge cut at its parent's edge, a heading
  // clipped at the viewport \u2014 so scan for it directly instead of leaving it to
  // whoever opens the screenshot.
  const clipped = [];
  let scanned = 0;
  for (const el of Array.from(document.body ? document.body.querySelectorAll("*") : [])) {
    if (scanned >= ${MAX_CLIP_SCAN}) break;
    scanned += 1;
    if (clipped.length >= 20) break;
    const own = Array.from(el.childNodes).some(
      (n) => n.nodeType === 3 && (n.textContent || "").trim().length > 0,
    );
    if (!own) continue;
    const r2 = el.getBoundingClientRect();
    if (r2.width <= 0 || r2.height <= 0) continue;
    const cs2 = getComputedStyle(el);
    if (cs2.visibility === "hidden" || cs2.display === "none") continue;
    const truncPx = el.clientWidth > 0 ? el.scrollWidth - el.clientWidth : 0;
    const pastPx = r2.right - window.innerWidth;
    const kind = truncPx >= ${CLIP_MIN_PX}
      ? "text_truncated"
      : pastPx >= ${CLIP_MIN_PX}
        ? "past_viewport"
        : null;
    if (kind === null) continue;
    clipped.push({
      tag: el.tagName.toLowerCase(),
      text: (el.textContent || "").replace(/\\s+/g, " ").trim().slice(0, 60),
      kind,
      overflow_px: Math.round(kind === "text_truncated" ? truncPx : pastPx),
      bbox: [Math.round(r2.x), Math.round(r2.y), Math.round(r2.width), Math.round(r2.height)],
    });
  }
  // A control cut off inside a box keeps its verdict, and a full list stays
  // whole, because past it the walk did not look. The place that takes the tap
  // is stamped, so that the caller can check that something is drawn there.
  const tapOperated = [];
  const confirmed = !tapConfirm || unreachable.length >= 25 ? unreachable : unreachable.filter((u, k) => {
    const place = u.reason === "clipped_off" ? undefined : tapPlace(reportedEls[k]);
    if (place === undefined) return true;
    place.setAttribute(${JSON.stringify(TAP_PLACE_ATTR)}, String(tapOperated.length));
    tapOperated.push(u);
    return false;
  });
  return {
    nodes: out,
    interactive_nodes: interactive,
    total_candidates: candidates,
    truncated: candidates > out.length,
    clipped,
    unreachable: confirmed,
    tap_operated: tapOperated,
    needs_inner_scroll: needsInnerScroll,
  };
})()`;
}
var SCENARIO_CLOCK_OFFSET_MS = (() => {
  const raw = Number((process.env.HATCH_SPACES_PAGE_EPOCH_MS ?? "").trim());
  return Number.isFinite(raw) && raw > 0 ? raw - Date.now() : null;
})();
function shiftTimeScript(offsetMs) {
  return `(() => {
  const OFFSET = ${offsetMs};
  const RealDate = Date;
  const now = () => RealDate.now() + OFFSET;
  function ShiftedDate(...args) {
    if (!new.target) return new RealDate(now()).toString();
    return Reflect.construct(RealDate, args.length === 0 ? [now()] : args, new.target);
  }
  ShiftedDate.prototype = RealDate.prototype;
  ShiftedDate.now = now;
  ShiftedDate.parse = RealDate.parse;
  ShiftedDate.UTC = RealDate.UTC;
  Object.defineProperty(ShiftedDate, "name", { value: "Date" });
  globalThis.Date = ShiftedDate;
})()`;
}
async function pollSdkIdle(page, timeoutMs) {
  const startedAt = Date.now();
  const probe = async () => {
    try {
      return await page.evaluate("typeof window.__hatchAuditSettle === 'function' ? window.__hatchAuditSettle() : null");
    } catch {
      return null;
    }
  };
  const first = await probe();
  if (first === null)
    return null;
  let idleStreak = 0;
  let last = first;
  while (Date.now() - startedAt < timeoutMs) {
    last = await probe() ?? 0;
    idleStreak = last === 0 ? idleStreak + 1 : 0;
    if (idleStreak >= SETTLE_STABLE_POLLS) {
      return { settled: true, settle_ms: Date.now() - startedAt, in_flight: 0 };
    }
    await page.waitForTimeout(SETTLE_POLL_INTERVAL_MS);
  }
  return { settled: false, settle_ms: Date.now() - startedAt, in_flight: last };
}
async function observeNodes(page, tapConfirm = false) {
  return await page.evaluate(observeWalkScript(NODE_SELECTOR, OBSERVE_ATTR, MAX_OBSERVE_NODES, tapConfirm));
}
async function undrawnTapPlaces(page, walk) {
  const undrawn = [];
  const deadline = performance.now() + 5000;
  const limit = { timeout: 1000 };
  const places = walk.tap_operated ?? [];
  for (const [i, control] of places.entries()) {
    if (performance.now() > deadline)
      return [...undrawn, ...places.slice(i)];
    const place = page.locator(`[${TAP_PLACE_ATTR}="${i}"]`);
    const shot = () => place.screenshot({ animations: "disabled", scale: "css", ...limit });
    const opacity = (value) => place.evaluate((el, v) => el.style.setProperty("opacity", v, "important"), value, limit);
    try {
      await place.evaluate((el) => el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }), undefined, limit);
      const shown = await shot();
      await opacity("0");
      const hidden = await shot();
      await opacity("");
      if (shown.equals(hidden))
        undrawn.push(control);
    } catch {
      undrawn.push(control);
    }
  }
  return undrawn;
}
async function ariaSnapshot(page) {
  try {
    return await page.locator("body").ariaSnapshot();
  } catch {
    return null;
  }
}
function clippedNodes(walk) {
  return (walk.clipped ?? []).filter((c) => c.text.trim().length > 0);
}

// src/phone-bar.ts
var PHONE_BAR_PX = 83;
var PHONE_BAR_VIEW_HEIGHT = 758;
var PHONE_BAR_LABEL = "the phone's bottom bar";
var PHONE_BAR_HOST_SCRIPT = `(() => {
  const apply = () => {
    if (!document.documentElement) return false;
    document.documentElement.style.setProperty("--bottom-padding", "${PHONE_BAR_PX}px");
    return true;
  };
  if (!apply()) {
    const watch = new MutationObserver(() => { if (apply()) watch.disconnect(); });
    watch.observe(document, { childList: true });
  }
})()`;
var insets = (bottom) => ({
  top: 0,
  topMax: 0,
  left: 0,
  leftMax: 0,
  right: 0,
  rightMax: 0,
  bottom,
  bottomMax: bottom
});
async function emulatePhoneBottomInset(context, page) {
  try {
    const cdp = await context.newCDPSession(page);
    await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: insets(PHONE_BAR_PX) });
    return cdp;
  } catch {
    return null;
  }
}
async function phoneBarPageMode(page) {
  const mode = await page.evaluate((px) => {
    const probe = document.createElement("div");
    probe.style.cssText = "position: fixed; left: 0; bottom: 0; width: 1px; height: env(safe-area-inset-bottom, 0px); visibility: hidden; pointer-events: none";
    document.documentElement.appendChild(probe);
    const inset = Math.round(probe.getBoundingClientRect().height);
    probe.remove();
    if (inset !== px)
      return "inset_not_applied";
    const doc = document.scrollingElement ?? document.documentElement;
    return doc.scrollHeight > window.innerHeight + 1 ? "scrolling_document" : "app_shell";
  }, PHONE_BAR_PX);
  return mode;
}
async function leavePhoneBarView(cdp, page, height) {
  await cdp.send("Emulation.setSafeAreaInsetsOverride", { insets: insets(0) }).catch(() => {});
  await page.evaluate(() => document.documentElement.style.removeProperty("--bottom-padding"));
  const size = page.viewportSize();
  await page.setViewportSize({ width: size?.width ?? 390, height });
}
async function drawPhoneBar(page) {
  await page.evaluate(({ attr, px, label }) => {
    const bar = document.createElement("div");
    bar.setAttribute(attr, label);
    bar.setAttribute("aria-hidden", "true");
    bar.style.cssText = [
      "display: block !important",
      "position: fixed !important",
      "left: 0 !important",
      "right: 0 !important",
      "bottom: 0 !important",
      `height: ${px}px !important`,
      "margin: 0 !important",
      "transform: none !important",
      "z-index: 2147483647 !important",
      "pointer-events: auto !important",
      "background: rgba(60, 60, 67, 0.55) !important"
    ].join("; ");
    document.documentElement.appendChild(bar);
  }, { attr: PHONE_BAR_ATTR, px: PHONE_BAR_PX, label: PHONE_BAR_LABEL });
}
async function removePhoneBar(page) {
  await page.evaluate((attr) => document.querySelector(`[${attr}]`)?.remove(), PHONE_BAR_ATTR);
}

// src/blueprint-capture.ts
import { createHash } from "crypto";
import { readFile } from "fs/promises";
import { join as join2 } from "path";
var BLUEPRINT_MAX_ROUTES = 5;
var BLUEPRINT_REPLACEMENTS_FILENAME = "replacements.json";
var NAV_SELECTOR = "nav a[href], nav button, [role='navigation'] a[href], [role='navigation'] button, [role='tab']";
var MAX_SLUG_CHARS = 40;
var SPACED_WORD = "(?:(?![\\u{2E80}-\\u{10FFFF}])[\\p{Alphabetic}\\p{N}])";
function controlDigest(key) {
  return createHash("sha256").update(key).digest("hex");
}
async function readReplacements(outputDir) {
  const raw = await readFile(join2(outputDir, BLUEPRINT_REPLACEMENTS_FILENAME), "utf8");
  const parsed = JSON.parse(raw);
  const valid = Array.isArray(parsed) && parsed.every((item) => typeof item?.found === "string" && typeof item?.placeholder === "string");
  if (!valid)
    throw new Error("the replacements file is not a list of replacements");
  return parsed;
}
function foundPattern(found) {
  const chars = Array.from(found.trim());
  const spaced = (char) => char !== undefined && new RegExp(SPACED_WORD, "u").test(char);
  const body = found.trim().split(/\s+/).map((word) => word.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")).join("\\s+");
  const before = spaced(chars[0]) ? `(?<!${SPACED_WORD})` : "";
  const after = spaced(chars.at(-1)) ? `(?!${SPACED_WORD})` : "";
  return `${before}${body}${after}`;
}
function longestFirst(replacements) {
  return [...replacements].sort((left, right) => right.found.length - left.found.length);
}
function replaceIn(text, replacements) {
  return longestFirst(replacements).reduce((current, { found, placeholder }) => current.replace(new RegExp(foundPattern(found), "giu"), () => placeholder), text);
}
async function navTargets(page, replacements) {
  const controls = await page.locator(NAV_SELECTOR).evaluateAll((elements) => {
    const textsOf = (control) => {
      const walker = document.createTreeWalker(control, NodeFilter.SHOW_TEXT);
      const runs = [];
      let previous = null;
      for (let node = walker.nextNode();node !== null; node = walker.nextNode()) {
        const value = node.nodeValue ?? "";
        const run = node.previousSibling === previous ? runs.at(-1) : undefined;
        if (run === undefined)
          runs.push([value]);
        else
          run.push(value);
        previous = node;
      }
      return runs;
    };
    return elements.map((control) => {
      const external = control instanceof HTMLAnchorElement && control.origin !== location.origin;
      const box = control.getBoundingClientRect();
      const usable = !external && box.width > 0 && box.height > 0;
      return { label: control.getAttribute("aria-label"), texts: textsOf(control), usable };
    });
  });
  return pickTargets(controls, replacements);
}
function pickTargets(controls, replacements) {
  const targets = [];
  controls.forEach(({ label, texts, usable }, index) => {
    const text = (label ?? texts.map((run) => run.join("")).join(" ")).replace(/\s+/g, " ").trim();
    const name = replaceIn(text, replacements);
    const key = text.replace(/\d+/g, "") || text;
    const taken = targets.some((target) => target.key === key);
    if (!usable || !name || taken || targets.length >= BLUEPRINT_MAX_ROUTES - 1)
      return;
    targets.push({ index, name, key });
  });
  return targets;
}
async function openNavTarget(page, index) {
  const control = page.locator(NAV_SELECTOR).nth(index);
  return control.click({ timeout: 5000 }).then(() => true).catch(() => false);
}
async function replacePageText(page, replacements) {
  if (replacements.length === 0)
    return { matched: [], unreplaced: [] };
  const rules = longestFirst(replacements).map((replacement) => ({
    ...replacement,
    pattern: foundPattern(replacement.found)
  }));
  const frames = page.frames();
  const swapped = new Set((await Promise.all(frames.map((frame) => frame.evaluate(swapPageText, rules)))).flat());
  return {
    matched: rules.filter((_, index) => swapped.has(index)).map(({ found }) => found),
    unreplaced: await unreplacedOn(page, replacements)
  };
}
async function unreplacedOn(page, replacements) {
  const frames = page.frames();
  const shown = (await Promise.all(frames.map((frame) => frame.evaluate(shownText)))).join(`
`);
  return replacements.filter(({ found }) => new RegExp(foundPattern(found), "iu").test(shown)).map(({ found }) => found);
}
function swapPageText(rules) {
  if (document.body === null)
    return [];
  const swapped = new Set;
  const swap = (text) => {
    rules.forEach(({ pattern }, index) => {
      if (new RegExp(pattern, "iu").test(text))
        swapped.add(index);
    });
    return rules.reduce((current, { pattern, placeholder }) => current.replace(new RegExp(pattern, "giu"), () => placeholder), text);
  };
  const swapRoot = (root) => {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: (node) => node.parentElement?.matches("script, style, noscript, template") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT
    });
    const nodes = [];
    for (let node = walker.nextNode();node !== null; node = walker.nextNode())
      nodes.push(node);
    for (let start = 0, end = 1;start < nodes.length; start = end, end = start + 1) {
      while (end < nodes.length && nodes[end].previousSibling === nodes[end - 1])
        end += 1;
      const run = nodes.slice(start, end);
      const text = run.map((node) => node.nodeValue ?? "").join("");
      const next = swap(text);
      if (next !== text)
        run.forEach((node, index) => node.nodeValue = index === 0 ? next : "");
    }
    const fields = root.querySelectorAll("input, textarea");
    for (const field of Array.from(fields)) {
      field.placeholder = swap(field.placeholder);
      field.value = swap(field.value);
    }
    const named = root.querySelectorAll("[aria-label], [title], [alt]");
    for (const element of Array.from(named)) {
      for (const name of ["aria-label", "title", "alt"]) {
        const value = element.getAttribute(name);
        if (value !== null)
          element.setAttribute(name, swap(value));
      }
    }
  };
  const roots = [document.body];
  for (const root of roots) {
    const shadows = Array.from(root.querySelectorAll("*"), (element) => element.shadowRoot);
    roots.push(...shadows.filter((shadow) => shadow !== null));
  }
  roots.forEach(swapRoot);
  return [...swapped];
}
function shownText() {
  if (document.body === null)
    return "";
  const roots = [document.body];
  for (const root of roots) {
    const shadows = Array.from(root.querySelectorAll("*"), (element) => element.shadowRoot);
    roots.push(...shadows.filter((shadow) => shadow !== null));
  }
  const childText = (child) => {
    if (child.nodeType === Node.TEXT_NODE)
      return child.nodeValue ?? "";
    if (!(child instanceof Element) || child.matches("script, style, template"))
      return "";
    return child.innerText ?? child.textContent ?? "";
  };
  const rootText = (root) => {
    const rendered = root instanceof ShadowRoot ? Array.from(root.childNodes, childText) : [root.innerText];
    const named = Array.from(root.querySelectorAll("[aria-label], [title], [alt]"));
    const labels = named.flatMap((element) => ["aria-label", "title", "alt"].map((name) => element.getAttribute(name) ?? ""));
    const fields = Array.from(root.querySelectorAll("input, textarea"), (field) => `${field.value}
${field.placeholder}`);
    const generated = Array.from(root.querySelectorAll("*")).flatMap((element) => ["::before", "::after"].map((pseudo) => getComputedStyle(element, pseudo).content)).filter((content) => content !== "none" && content !== "normal");
    return [...rendered, ...labels, ...fields, ...generated];
  };
  return roots.flatMap(rootText).join(`
`);
}
function routeSlug(name, taken) {
  const base = name.replace(/\d+/g, " ").normalize("NFKD").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, MAX_SLUG_CHARS).replace(/-+$/g, "") || "route";
  let slug = base;
  for (let suffix = 2;taken.has(slug); suffix += 1) {
    slug = `${base.slice(0, MAX_SLUG_CHARS - String(suffix).length - 1)}-${suffix}`;
  }
  taken.add(slug);
  return slug;
}

// src/target-views.ts
var TV_VIEWPORT = { width: 960, height: 540 };
var CHARM_VIEWPORT = { width: 480, height: 480 };
var CHARM_CORNER_RADIUS = 144;
var WIDGET_BACKDROPS = { light: "#ffffff", dark: "#1c1c1e" };
var WIDGET_VIEWPORTS = {
  "widget-small": { size: "small", width: 168, height: 168 },
  "widget-medium": { size: "medium", width: 360, height: 168 },
  "widget-large": { size: "large", width: 360, height: 360 }
};
function normalizeWidgetId(raw) {
  const id = (raw ?? "").trim();
  return /^[a-z0-9_-]{1,64}$/.test(id) ? id : "default";
}
function targetViewLabel(spec) {
  return isWidgetView(spec.name) && spec.colorScheme === "dark" ? `${spec.name}-dark` : spec.name;
}
function isWidgetView(name) {
  return name.startsWith("widget-");
}
function targetViewSpec(name, widgetId, colorScheme = "light") {
  if (name === "tv") {
    return {
      name,
      viewport: { ...TV_VIEWPORT },
      hash: "hatch_target=tv&hatch_theme=dark",
      colorScheme: "dark",
      backdrop: null,
      inset: { x: Math.round(TV_VIEWPORT.width * 0.05), y: Math.round(TV_VIEWPORT.height * 0.05) },
      cornerRadius: 0,
      checkFocus: true,
      fileName: "screenshot-tv.png"
    };
  }
  if (name === "charm") {
    return {
      name,
      viewport: { ...CHARM_VIEWPORT },
      hash: "hatch_target=charm&hatch_theme=dark",
      colorScheme: "dark",
      backdrop: null,
      inset: { x: 0, y: 0 },
      cornerRadius: CHARM_CORNER_RADIUS,
      checkFocus: false,
      fileName: "screenshot-charm.png"
    };
  }
  if (name === "display_glasses") {
    return {
      name,
      viewport: { width: 600, height: 600 },
      hash: "hatch_target=display_glasses&hatch_theme=dark",
      colorScheme: "dark",
      backdrop: null,
      inset: { x: 0, y: 0 },
      cornerRadius: 0,
      checkFocus: true,
      fileName: "screenshot-display_glasses.png"
    };
  }
  const widget = WIDGET_VIEWPORTS[name];
  const params = new URLSearchParams({
    hatch_view: "widget",
    hatch_widget: normalizeWidgetId(widgetId),
    hatch_size: widget.size,
    hatch_theme: colorScheme
  });
  const spec = {
    name,
    viewport: { width: widget.width, height: widget.height },
    hash: params.toString(),
    colorScheme,
    backdrop: WIDGET_BACKDROPS[colorScheme],
    inset: { x: 0, y: 0 },
    cornerRadius: 0,
    checkFocus: false
  };
  return { ...spec, fileName: `screenshot-${targetViewLabel(spec)}.png` };
}
function targetViewSpecs(targets, widgetId) {
  const specs = [];
  if (targets.includes("tv"))
    specs.push(targetViewSpec("tv", widgetId));
  if (targets.includes("charm"))
    specs.push(targetViewSpec("charm", widgetId));
  if (targets.includes("display_glasses"))
    specs.push(targetViewSpec("display_glasses", widgetId));
  if (targets.includes("widget")) {
    for (const scheme of ["light", "dark"]) {
      for (const name of ["widget-small", "widget-medium", "widget-large"]) {
        specs.push(targetViewSpec(name, widgetId, scheme));
      }
    }
  }
  return specs;
}
var WIDGET_MIN_FONT_PX = 11;
var OUTSIDE_LIMIT = 6;
function paintHostBackdrop(color) {
  const style = document.createElement("style");
  style.id = "hatch-audit-host-backdrop";
  style.textContent = `html::before{content:"";position:fixed;inset:0;z-index:-2147483647;pointer-events:none;background:${color}}`;
  document.head.append(style);
}
function measureTargetView(args) {
  const doc = document.documentElement;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const slack = 2;
  const root = document.querySelector("[data-generated-space-root]");
  const overflow = (content, box) => {
    const px = Math.round(content - box);
    return px > slack ? px : 0;
  };
  const scroll_x_px = Math.max(overflow(doc.scrollWidth, vw), root ? overflow(root.scrollWidth, root.clientWidth) : 0);
  const scroll_y_px = Math.max(overflow(doc.scrollHeight, vh), root ? overflow(root.scrollHeight, root.clientHeight) : 0);
  const left = args.inset.x - slack;
  const top = args.inset.y - slack;
  const right = vw - args.inset.x + slack;
  const bottom = vh - args.inset.y + slack;
  const describe = (el) => {
    const tag = el.tagName.toLowerCase();
    const id = el.id ? `#${el.id}` : "";
    const cls = typeof el.className === "string" && el.className.trim() ? `.${el.className.trim().split(/\s+/).slice(0, 2).join(".")}` : "";
    return `${tag}${id}${cls}`.slice(0, 80);
  };
  const visible = (el) => {
    const style = window.getComputedStyle(el);
    return style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.05;
  };
  const radius = args.cornerRadius;
  const pastCorner = (x, y) => {
    if (radius <= 0)
      return false;
    const cx = Math.min(Math.max(x, radius), vw - radius);
    const cy = Math.min(Math.max(y, radius), vh - radius);
    return Math.hypot(x - cx, y - cy) > radius + slack;
  };
  const isOutside = (rect) => rect.width > 0 && rect.height > 0 && (rect.left < left || rect.top < top || rect.right > right || rect.bottom > bottom || pastCorner(rect.left, rect.top) || pastCorner(rect.right, rect.top) || pastCorner(rect.left, rect.bottom) || pastCorner(rect.right, rect.bottom));
  const outside = [];
  const seen = new Set;
  const walker = document.createTreeWalker(document.body ?? doc, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode();node && outside.length < args.limit; node = walker.nextNode()) {
    const text = (node.textContent ?? "").trim();
    const parent = node.parentElement;
    if (!text || !parent || seen.has(parent) || !visible(parent))
      continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    if (isOutside(range.getBoundingClientRect())) {
      seen.add(parent);
      outside.push({ selector: describe(parent), text: text.slice(0, 60) });
    }
  }
  const controlSelector = "button, a[href], input, select, textarea, [tabindex]";
  const controls = Array.from(document.querySelectorAll(controlSelector));
  for (const el of controls) {
    if (outside.length >= args.limit)
      break;
    if (seen.has(el) || !visible(el))
      continue;
    if (isOutside(el.getBoundingClientRect())) {
      seen.add(el);
      const label = (el.getAttribute("aria-label") ?? el.textContent ?? "").trim();
      outside.push({ selector: describe(el), text: label.slice(0, 60) });
    }
  }
  let requires_starting_focus;
  let focused = null;
  if (args.checkFocus) {
    const active = document.activeElement;
    const isVisibleControl = (element) => {
      const rect = element.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0 && !isOutside(rect) && !element.matches(':disabled, input[type="hidden"]') && !element.closest('[inert], [aria-disabled="true"], [aria-hidden="true"]') && element.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
    };
    if (args.displayGlasses) {
      requires_starting_focus = controls.some(isVisibleControl);
    }
    if (active && active !== document.body && active !== doc && (!args.displayGlasses || active.matches(controlSelector) && isVisibleControl(active))) {
      const label = (active.getAttribute("aria-label") ?? active.textContent ?? "").trim();
      focused = `${describe(active)}${label ? ` "${label.slice(0, 40)}"` : ""}`;
    }
  }
  let low_contrast = [];
  let opaque_background = null;
  let control_count = 0;
  const controls_seen = [];
  const small_text = [];
  if (args.backdrop !== null) {
    const inView = (rect) => rect.width > 0 && rect.height > 0 && rect.right > 0 && rect.bottom > 0 && rect.left < vw && rect.top < vh;
    const tappable = document.querySelectorAll('button, a[href], [role="button"], [role="link"], input:not([type="hidden"]), select, textarea');
    for (const el of Array.from(tappable)) {
      if (!visible(el) || !inView(el.getBoundingClientRect()) || el.parentElement?.closest('button, a[href], [role="button"], [role="link"]'))
        continue;
      control_count += 1;
      if (controls_seen.length < args.limit) {
        const label = (el.getAttribute("aria-label") ?? el.textContent ?? "").trim();
        controls_seen.push({ selector: describe(el), text: label.slice(0, 60) });
      }
    }
    const sized = new Set;
    const runs = document.createTreeWalker(document.body ?? doc, NodeFilter.SHOW_TEXT);
    for (let node = runs.nextNode();node && small_text.length < args.limit; node = runs.nextNode()) {
      const text = (node.textContent ?? "").trim();
      const parent = node.parentElement;
      if (!text || !parent || sized.has(parent) || !visible(parent))
        continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      if (!inView(range.getBoundingClientRect()))
        continue;
      const px = Number.parseFloat(window.getComputedStyle(parent).fontSize);
      if (Number.isFinite(px) && px < args.minFontPx - 0.25) {
        sized.add(parent);
        small_text.push({ selector: describe(parent), text: text.slice(0, 60), px: Math.round(px * 10) / 10 });
      }
    }
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const rgba = (color) => {
      if (!ctx)
        return [0, 0, 0, 0];
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = "#000";
      ctx.fillStyle = color;
      ctx.fillRect(0, 0, 1, 1);
      const [r = 0, g = 0, b = 0, a = 0] = ctx.getImageData(0, 0, 1, 1).data;
      return [r, g, b, a / 255];
    };
    const over = (top, under) => [
      top[0] * top[3] + under[0] * (1 - top[3]),
      top[1] * top[3] + under[1] * (1 - top[3]),
      top[2] * top[3] + under[2] * (1 - top[3])
    ];
    const luminance = ([r, g, b]) => {
      const channel = (v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
    };
    const hex = ([r, g, b]) => `#${[r, g, b].map((v) => Math.round(v).toString(16).padStart(2, "0")).join("")}`;
    const [br, bg, bb] = rgba(args.backdrop);
    const host = [br, bg, bb];
    const area = vw * vh;
    const shells = [doc, document.body, root, document.querySelector(".hatch-space-root")];
    for (const el of shells) {
      if (!el || opaque_background)
        continue;
      const fill = rgba(window.getComputedStyle(el).backgroundColor);
      if (fill[3] >= 0.9)
        opaque_background = `${describe(el)} ${hex(over(fill, host))}`;
    }
    if (!opaque_background) {
      for (const el of Array.from(document.body?.querySelectorAll("*") ?? [])) {
        const rect = el.getBoundingClientRect();
        if (rect.width * rect.height < area * 0.9 || !visible(el))
          continue;
        const fill = rgba(window.getComputedStyle(el).backgroundColor);
        if (fill[3] >= 0.9) {
          opaque_background = `${describe(el)} ${hex(over(fill, host))}`;
          break;
        }
      }
    }
    const STOP = /(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\([^()]*\)|#[0-9a-f]{3,8}\b/gi;
    const behind = (el) => {
      const layers = [];
      for (let node = el;node; node = node.parentElement) {
        const style = window.getComputedStyle(node);
        const image = style.backgroundImage;
        if (image.includes("url("))
          return null;
        const fill = rgba(style.backgroundColor);
        const stops = image === "none" ? [] : (image.match(STOP) ?? []).map(rgba);
        if (stops.length > 0)
          layers.push(stops);
        if (fill[3] > 0)
          layers.push([fill]);
        if (fill[3] >= 0.99 || stops.length > 0 && stops.every((stop) => stop[3] >= 0.99))
          break;
      }
      let candidates = [host];
      for (const layer of layers.reverse()) {
        candidates = candidates.flatMap((under) => layer.map((top) => over(top, under))).slice(0, 16);
      }
      return candidates;
    };
    const media = Array.from(document.body?.querySelectorAll("*") ?? []).filter((el) => visible(el) && (/^(img|video|canvas|picture|iframe|object|embed)$/i.test(el.tagName) || window.getComputedStyle(el).backgroundImage.includes("url(")));
    const overMedia = (el, rect) => {
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      return media.some((item) => {
        const box = item.getBoundingClientRect();
        if (x < box.left || x > box.right || y < box.top || y > box.bottom)
          return false;
        for (let node = el;node && node !== item && !node.contains(item); node = node.parentElement) {
          if (rgba(window.getComputedStyle(node).backgroundColor)[3] >= 0.99)
            return false;
        }
        return true;
      });
    };
    const ratioOf = (ink, back) => {
      const [hi, lo] = [luminance(ink), luminance(back)].sort((a, b) => b - a);
      return (hi + 0.05) / (lo + 0.05);
    };
    const flagged = new Set;
    const texts = document.createTreeWalker(document.body ?? doc, NodeFilter.SHOW_TEXT);
    for (let node = texts.nextNode();node && low_contrast.length < args.limit; node = texts.nextNode()) {
      const text = (node.textContent ?? "").trim();
      const parent = node.parentElement;
      if (!text || !parent || flagged.has(parent) || !visible(parent))
        continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      const rect = range.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0 || rect.bottom < 0 || rect.top > vh)
        continue;
      const style = window.getComputedStyle(parent);
      if (style.backgroundClip === "text" || style.getPropertyValue("-webkit-background-clip") === "text")
        continue;
      const backs = behind(parent);
      if (backs === null || overMedia(parent, rect))
        continue;
      const color = rgba(style.color);
      const best = Math.max(...backs.map((back) => ratioOf(over(color, back), back)));
      const ratio = Math.round(best * 10) / 10;
      if (ratio < 3) {
        flagged.add(parent);
        low_contrast.push({ selector: describe(parent), text: text.slice(0, 60), ratio });
      }
    }
    low_contrast = low_contrast.slice(0, args.limit);
  }
  return {
    requires_starting_focus,
    scroll_x_px,
    scroll_y_px,
    outside,
    focused,
    low_contrast,
    opaque_background,
    control_count,
    controls: controls_seen,
    small_text
  };
}

// src/quality-probes.ts
var PROBE_TIMEOUT_MS = 5000;
var NARROW_COLUMN_MIN_TEXT_CHARS = 40;
var NARROW_COLUMN_MAX_UTILIZATION = 0.56;
var MAX_CONTRAST_ISSUES = 8;
var MAX_MOBILE_ISSUES = 10;
var MAX_A11Y_ISSUES = 10;
var MAX_UI_QUALITY_ISSUES = 12;
async function withProbeTimeout(work, label, timeoutMs = PROBE_TIMEOUT_MS) {
  work.catch(() => {});
  if (timeoutMs <= 0) {
    throw new Error(`${label} timed out`);
  }
  let timer;
  try {
    return await Promise.race([
      work,
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out`)), timeoutMs);
        timer.unref?.();
      })
    ]);
  } finally {
    if (timer !== undefined)
      clearTimeout(timer);
  }
}
function classifyDesktopLayout(viewportWidth, contentSpanPx, bodyTextLength, wideInputs = []) {
  const width = Math.max(0, Math.round(viewportWidth));
  const span = Math.max(0, Math.round(contentSpanPx));
  const utilization = width > 0 ? Number((span / width).toFixed(3)) : 0;
  const narrow = width >= 1000 && bodyTextLength >= NARROW_COLUMN_MIN_TEXT_CHARS && span > 0 && utilization < NARROW_COLUMN_MAX_UTILIZATION;
  return {
    viewport_width: width,
    content_span_px: span,
    width_utilization: utilization,
    narrow_column: narrow,
    wide_inputs: wideInputs
  };
}
async function evaluateDesktopLayout(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    const raw = await withProbeTimeout(page.evaluate(() => {
      const W = document.documentElement.clientWidth;
      const H = window.innerHeight;
      const bodyTextLength = (document.body.innerText || "").trim().length;
      const cs = (e) => window.getComputedStyle(e);
      let minLeft = W;
      let maxRight = 0;
      for (const e of document.querySelectorAll("body *")) {
        if (e.closest("svg") && e.tagName.toLowerCase() !== "svg")
          continue;
        const r = e.getBoundingClientRect();
        if (r.top >= H * 1.5 || r.bottom <= 0)
          continue;
        if (r.width >= W * 0.96 || r.width < 20 || r.height < 12)
          continue;
        const s = cs(e);
        if (s.visibility === "hidden" || s.display === "none" || parseFloat(s.opacity) <= 0.05) {
          continue;
        }
        if (r.left >= 0 && r.left < minLeft)
          minLeft = r.left;
        if (r.right <= W + 2 && r.right > maxRight)
          maxRight = r.right;
      }
      const span = maxRight > minLeft ? maxRight - minLeft : 0;
      const wideInputs = [];
      if (W >= 1200) {
        for (const inp of document.querySelectorAll('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="range"]):not([type="color"]), select')) {
          if (wideInputs.length >= 6)
            break;
          const r = inp.getBoundingClientRect();
          const s = cs(inp);
          if (r.width > 720 && r.height > 12 && s.visibility !== "hidden" && s.display !== "none") {
            const name = (inp.getAttribute("aria-label") || inp.getAttribute("placeholder") || inp.getAttribute("name") || inp.tagName.toLowerCase()).trim().slice(0, 28);
            wideInputs.push(`${inp.tagName.toLowerCase()} "${name}" (${Math.round(r.width)}px wide)`);
          }
        }
      }
      return { viewportWidth: W, contentSpanPx: span, bodyTextLength, wideInputs };
    }), "desktop layout probe", timeoutMs);
    return classifyDesktopLayout(raw.viewportWidth, raw.contentSpanPx, raw.bodyTextLength, raw.wideInputs);
  } catch {
    return null;
  }
}
async function evaluateContrast(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      if (!document.body)
        return null;
      const cs = (e) => window.getComputedStyle(e);
      const cv = document.createElement("canvas");
      cv.width = 1;
      cv.height = 1;
      const cx = cv.getContext("2d", { willReadFrequently: true });
      if (!cx)
        return null;
      const rgba = (c) => {
        if (!c || c === "transparent")
          return [0, 0, 0, 0];
        cx.clearRect(0, 0, 1, 1);
        cx.fillStyle = "#000";
        cx.fillStyle = c;
        cx.fillRect(0, 0, 1, 1);
        const p = cx.getImageData(0, 0, 1, 1).data;
        return [p[0] ?? 0, p[1] ?? 0, p[2] ?? 0, (p[3] ?? 0) / 255];
      };
      const over = (f, b) => {
        const a = f[3];
        return [
          f[0] * a + b[0] * (1 - a),
          f[1] * a + b[1] * (1 - a),
          f[2] * a + b[2] * (1 - a),
          1
        ];
      };
      const probe = document.createElement("div");
      probe.style.cssText = "background:Canvas;position:absolute;width:0;height:0";
      document.body.appendChild(probe);
      const canvasBg = rgba(cs(probe).backgroundColor);
      probe.remove();
      const bgOf = (el) => {
        const layers = [];
        for (let cur = el;cur; cur = cur.parentElement) {
          const s = cs(cur);
          if (s.backgroundImage !== "none")
            return null;
          const c = rgba(s.backgroundColor);
          if (c[3] > 0) {
            layers.push(c);
            if (c[3] >= 1)
              break;
          }
        }
        let base = canvasBg;
        for (let i = layers.length - 1;i >= 0; i--) {
          const layer = layers[i];
          if (layer)
            base = over(layer, base);
        }
        return base;
      };
      const lum = (c) => {
        const f = (v) => {
          const x = v / 255;
          return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
      };
      const hex = (c) => "#" + c.slice(0, 3).map((v) => Math.round(v).toString(16).padStart(2, "0")).join("");
      const seen = new Map;
      for (const e of document.querySelectorAll("body *")) {
        const direct = [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent || "").join("");
        if (!/\S/.test(direct))
          continue;
        const r = e.getBoundingClientRect();
        const s = cs(e);
        if (r.width < 2 || r.height < 2 || s.visibility === "hidden" || parseFloat(s.opacity) === 0) {
          continue;
        }
        const bg = bgOf(e);
        if (!bg)
          continue;
        const fg = over(rgba(s.color), bg);
        const l1 = lum(fg);
        const l2 = lum(bg);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        const px = parseFloat(s.fontSize);
        const large = px >= 24 || px >= 18.66 && parseFloat(s.fontWeight) >= 700;
        const needed = large ? 3 : 4.5;
        if (ratio < needed) {
          const fgHex = hex(fg);
          const bgHex = hex(bg);
          const key = `${fgHex}|${bgHex}|${needed}`;
          const prev = seen.get(key);
          if (prev) {
            prev.count += 1;
          } else {
            const txt = (e.innerText || direct).trim().replace(/\s+/g, " ").slice(0, 28);
            seen.set(key, {
              ratio: Number(ratio.toFixed(2)),
              needed,
              element: `${e.tagName.toLowerCase()} "${txt}"`,
              font_size_px: Math.round(px),
              foreground: fgHex,
              background: bgHex,
              count: 1
            });
          }
        }
      }
      for (const svgEl of document.querySelectorAll("svg text, .recharts-rectangle, .recharts-sector")) {
        const r = svgEl.getBoundingClientRect();
        const s = cs(svgEl);
        if (r.width < 2 || r.height < 2 || s.visibility === "hidden" || parseFloat(s.opacity) === 0) {
          continue;
        }
        const bg = bgOf(svgEl.closest("svg")?.parentElement || svgEl.parentElement);
        if (!bg)
          continue;
        const fill = s.fill && s.fill !== "none" ? s.fill : s.color;
        if (!fill || fill === "none" || fill.startsWith("url("))
          continue;
        const fg = over(rgba(fill), bg);
        const l1 = lum(fg);
        const l2 = lum(bg);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        const isText = svgEl.tagName.toLowerCase() === "text";
        const needed = isText ? 4.5 : 1.8;
        if (ratio < needed) {
          const fgHex = hex(fg);
          const bgHex = hex(bg);
          const key = `svg|${fgHex}|${bgHex}|${needed}`;
          const prev = seen.get(key);
          if (prev) {
            prev.count += 1;
          } else {
            const txt = isText ? (svgEl.textContent || "").trim().replace(/\s+/g, " ").slice(0, 28) : "chart series";
            seen.set(key, {
              ratio: Number(ratio.toFixed(2)),
              needed,
              element: isText ? `svg text "${txt}"` : `svg ${svgEl.tagName.toLowerCase()} "${txt}"`,
              font_size_px: isText ? Math.round(parseFloat(s.fontSize) || 12) : 0,
              foreground: fgHex,
              background: bgHex,
              count: 1
            });
          }
        }
      }
      return [...seen.values()].sort((a, b) => a.ratio - b.ratio).slice(0, cap);
    }, MAX_CONTRAST_ISSUES), "contrast probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateMobileErgonomics(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      const cs = (e) => window.getComputedStyle(e);
      const vis = (e) => {
        if (e.closest("svg") && e.tagName.toLowerCase() !== "svg")
          return false;
        const r = e.getBoundingClientRect();
        const s = cs(e);
        return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none" && parseFloat(s.opacity) > 0.05;
      };
      const small_text = [];
      const small_targets = [];
      const all = [...document.querySelectorAll("body *")].filter(vis);
      for (const e of all) {
        if (small_text.length >= cap)
          break;
        const hasDirect = [...e.childNodes].some((n) => n.nodeType === 3 && (n.textContent || "").trim().length > 0);
        if (!hasDirect)
          continue;
        const fs = parseFloat(cs(e).fontSize);
        if (fs > 0 && fs < 11.5) {
          const t = (e.textContent || "").trim().replace(/\s+/g, " ").slice(0, 28);
          if (t)
            small_text.push(`${e.tagName.toLowerCase()} "${t}" (${fs.toFixed(1)}px)`);
        }
      }
      const CTL = 'button,a[href],select,textarea,input:not([type="hidden"]),[role="button"],[role="tab"]';
      for (const e of all) {
        if (small_targets.length >= cap)
          break;
        if (!e.matches(CTL) || e.parentElement?.closest('button,[role="button"],a[href]')) {
          continue;
        }
        const r = e.getBoundingClientRect();
        const tag = e.tagName.toLowerCase();
        const inpType = (e.getAttribute("type") || "").toLowerCase();
        let hitW = r.width;
        let hitH = r.height;
        if (tag === "input" && (inpType === "checkbox" || inpType === "radio")) {
          const lbl = e.closest("label");
          if (lbl) {
            const lr = lbl.getBoundingClientRect();
            hitW = Math.max(hitW, lr.width);
            hitH = Math.max(hitH, lr.height);
          }
        }
        if (hitH < 30 || hitW < 28) {
          const name = (e.getAttribute("aria-label") || e.innerText || e.getAttribute("placeholder") || "").trim().replace(/\s+/g, " ").slice(0, 26);
          small_targets.push(`${tag} "${name || "unnamed"}" (${Math.round(hitW)}x${Math.round(hitH)}px)`);
        }
      }
      return { small_text, small_targets };
    }, MAX_MOBILE_ISSUES), "mobile ergonomics probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateAccessibility(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      const cs = (e) => window.getComputedStyle(e);
      const vis = (e) => {
        if (e.closest("svg") && e.tagName.toLowerCase() !== "svg")
          return false;
        const r = e.getBoundingClientRect();
        const s = cs(e);
        return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.display !== "none" && parseFloat(s.opacity) > 0.05;
      };
      const labelOf = (e) => {
        const aria = e.getAttribute("aria-label") || "";
        const lblBy = e.getAttribute("aria-labelledby") || "";
        let lblTxt = "";
        if (lblBy) {
          lblTxt = lblBy.split(/\s+/).map((id) => document.getElementById(id)?.textContent?.trim() || "").join(" ").trim();
        }
        const id = e.getAttribute("id");
        let htmlLbl = "";
        if (id) {
          const l = document.querySelector(`label[for="${CSS.escape(id)}"]`);
          if (l)
            htmlLbl = (l.textContent || "").trim();
        }
        const wrapLbl = e.closest("label")?.textContent?.trim() || "";
        const imgAlt = e.querySelector("img[alt]")?.getAttribute("alt") || "";
        const txt = (e.innerText || e.textContent || "").trim();
        const title = e.getAttribute("title") || "";
        return (aria || lblTxt || htmlLbl || wrapLbl || txt || imgAlt || title).replace(/\s+/g, " ").trim();
      };
      const unnamed_controls = [];
      const unlabeled_inputs = [];
      const clickable_non_semantic = [];
      const hidden_focus_outline = [];
      const all = [...document.querySelectorAll("body *")].filter(vis);
      const CTL = 'button,a[href],select,textarea,input:not([type="hidden"]),[role="button"],[role="tab"]';
      for (const e of all) {
        const tag = e.tagName.toLowerCase();
        if (e.matches(CTL) && !e.parentElement?.closest('button,[role="button"],a[href]')) {
          const lbl = labelOf(e);
          const inlineStyle = (e.getAttribute("style") || "").toLowerCase();
          if (hidden_focus_outline.length < cap && /outline\s*:\s*(none|0(?:px)?)(?:\s*;|\s*$)/.test(inlineStyle)) {
            hidden_focus_outline.push(`${tag} "${(lbl || "unnamed").slice(0, 24)}"`);
          }
          if (tag === "input" || tag === "select" || tag === "textarea") {
            if (!lbl && unlabeled_inputs.length < cap) {
              const inpType = e.getAttribute("type") || "text";
              const ph = (e.getAttribute("placeholder") || "").slice(0, 24);
              unlabeled_inputs.push(`${tag}[type=${inpType}] placeholder="${ph}"`);
            }
          } else if (!lbl && unnamed_controls.length < cap) {
            unnamed_controls.push(`${tag}.${(e.className || "").toString().slice(0, 28)}`);
          }
        } else if (clickable_non_semantic.length < cap && tag !== "button" && tag !== "a" && tag !== "input" && tag !== "select" && tag !== "textarea" && tag !== "label" && tag !== "summary" && !e.getAttribute("role") && !e.closest('button,a,label,summary,[role="button"],[role="tab"],[role="option"],[role="menuitem"]') && cs(e).cursor === "pointer") {
          const t = (e.textContent || "").trim().replace(/\s+/g, " ").slice(0, 28);
          clickable_non_semantic.push(`${tag} "${t}"`);
        }
      }
      return { unnamed_controls, unlabeled_inputs, clickable_non_semantic, hidden_focus_outline };
    }, MAX_A11Y_ISSUES), "accessibility probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateUiQuality(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      const H = window.innerHeight;
      const n = Math.round;
      const cs = (e) => window.getComputedStyle(e);
      const rectMap = new Map;
      const R = (e) => {
        let r = rectMap.get(e);
        if (!r) {
          r = e.getBoundingClientRect();
          rectMap.set(e, r);
        }
        return r;
      };
      const vis = (e) => {
        if (e.parentElement?.closest("svg"))
          return false;
        const r = R(e);
        const s = cs(e);
        return r.width > 1 && r.height > 1 && s.visibility !== "hidden" && s.opacity !== "0" && r.top < H * 3 && r.bottom > -H;
      };
      const lab = (e) => {
        const val = e.value;
        const ph = e.getAttribute("placeholder");
        const raw = e.innerText || val || ph || e.getAttribute("aria-label") || e.getAttribute("alt") || "";
        return `${e.tagName.toLowerCase()} "${String(raw).trim().replace(/\s+/g, " ").slice(0, 24)}"`;
      };
      const CTL = "button,select,textarea,input:not([type=checkbox]):not([type=radio]):not([type=hidden]),[role=button],[role=tab]";
      const controls = [...document.querySelectorAll("body *")].filter((e) => vis(e) && e.matches(CTL) && !e.parentElement?.closest("button,[role=button]"));
      const out = [];
      for (let i = 0;i < controls.length && out.length < cap; i++) {
        const ci = controls[i];
        if (!ci)
          continue;
        const a = R(ci);
        for (let j = i + 1;j < controls.length && out.length < cap; j++) {
          const cj = controls[j];
          if (!cj)
            continue;
          const b = R(cj);
          const ov = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
          const gap = Math.max(a.left, b.left) - Math.min(a.right, b.right);
          if (ov > 0.5 * Math.min(a.height, b.height) && gap >= -1 && gap < 48) {
            const dh = Math.abs(a.height - b.height);
            const dc = Math.abs((a.top + a.bottom - b.top - b.bottom) / 2);
            if (dh >= 4 || dc >= 3) {
              out.push(`row mismatch: ${lab(ci)} (${n(a.height)}px) vs ${lab(cj)} (${n(b.height)}px), centers ${n(dc)}px apart`);
            }
          }
        }
      }
      return out.slice(0, cap);
    }, MAX_UI_QUALITY_ISSUES), "ui quality probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateRawEmojiGlyphs(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      const cs = (e) => window.getComputedStyle(e);
      const emojiRe = /\p{Extended_Pictographic}/gu;
      const canvas = document.createElement("canvas");
      canvas.width = 24;
      canvas.height = 24;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx)
        return null;
      const notdefCache = new Map;
      const renderPixels = (glyph, font) => {
        ctx.clearRect(0, 0, 24, 24);
        ctx.fillStyle = "#000";
        ctx.textBaseline = "middle";
        ctx.textAlign = "center";
        ctx.font = font;
        ctx.fillText(glyph, 12, 12);
        return ctx.getImageData(0, 0, 24, 24).data;
      };
      const isMissingGlyph = (glyph, fontFamily) => {
        const font = `16px ${fontFamily || "sans-serif"}`;
        let notdef = notdefCache.get(font);
        if (!notdef) {
          notdef = renderPixels("\uDBFF\uDFFD", font);
          notdefCache.set(font, notdef);
        }
        const actual = renderPixels(glyph, font);
        let hasInk = false;
        let sameAsNotdef = true;
        for (let i = 3;i < actual.length; i += 4) {
          if ((actual[i] ?? 0) > 10)
            hasInk = true;
          if (Math.abs((actual[i] ?? 0) - (notdef[i] ?? 0)) > 16) {
            sameAsNotdef = false;
          }
        }
        return !hasInk || sameAsNotdef;
      };
      const out = [];
      for (const el of document.querySelectorAll("body *")) {
        if (out.length >= cap)
          break;
        if (el.closest("svg"))
          continue;
        const r = el.getBoundingClientRect();
        const s = cs(el);
        if (r.width < 1 || r.height < 1 || s.visibility === "hidden" || s.display === "none") {
          continue;
        }
        const direct = [...el.childNodes].filter((node) => node.nodeType === 3).map((node) => node.textContent || "").join("");
        const matches = direct.match(emojiRe);
        if (!matches)
          continue;
        for (const glyph of matches) {
          if ((glyph.codePointAt(0) ?? 0) >= 8960 && isMissingGlyph(glyph, s.fontFamily)) {
            out.push(`${el.tagName.toLowerCase()} "${direct.trim().replace(/\s+/g, " ").slice(0, 28)}"`);
            break;
          }
        }
      }
      return out;
    }, 6), "raw emoji glyph probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateBrokenImages(page, timeoutMs = PROBE_TIMEOUT_MS) {
  try {
    return await withProbeTimeout(page.evaluate((cap) => {
      const cs = (e) => window.getComputedStyle(e);
      const pageOrigin = window.location.origin;
      const out = [];
      for (const img of document.querySelectorAll("img")) {
        if (out.length >= cap)
          break;
        const s = cs(img);
        if (s.display === "none" || s.visibility === "hidden" || parseFloat(s.opacity) <= 0.05) {
          continue;
        }
        const src = (img.getAttribute("src") || "").trim();
        const alt = (img.getAttribute("alt") || "").trim().slice(0, 28);
        if (src && !src.startsWith("data:") && !src.startsWith("blob:")) {
          try {
            const resolved = new URL(src, window.location.href);
            if ((resolved.protocol === "http:" || resolved.protocol === "https:") && resolved.origin !== pageOrigin) {
              continue;
            }
          } catch {}
        }
        if (!src || img.complete && img.naturalWidth === 0) {
          const label = alt ? `alt="${alt}"` : src.slice(0, 40) || "(empty src)";
          out.push(`img (${label})`);
        }
      }
      return out;
    }, 6), "broken images probe", timeoutMs);
  } catch {
    return null;
  }
}
async function evaluateTabletOverflow(page, timeoutMs = PROBE_TIMEOUT_MS) {
  const original = page.viewportSize();
  try {
    return await withProbeTimeout((async () => {
      await page.setViewportSize({ width: 1024, height: 768 });
      return await page.evaluate(() => {
        const cw = document.documentElement.clientWidth;
        const sw = document.documentElement.scrollWidth;
        return Math.max(0, Math.round(sw - cw));
      });
    })(), "tablet overflow probe", timeoutMs);
  } catch {
    return null;
  } finally {
    if (original) {
      await withProbeTimeout(page.setViewportSize(original), "tablet viewport restore", Math.min(250, Math.max(1, timeoutMs))).catch(() => {});
    }
  }
}
async function evaluateMobileLandscape(page, timeoutMs = PROBE_TIMEOUT_MS) {
  const original = page.viewportSize();
  try {
    return await withProbeTimeout((async () => {
      await page.setViewportSize({ width: 844, height: 390 });
      return await page.evaluate(() => {
        const cw = document.documentElement.clientWidth;
        const sw = document.documentElement.scrollWidth;
        const vh = window.innerHeight || 390;
        let maxTopChrome = 0;
        for (const el of document.querySelectorAll("header, nav, [role='banner'], body > *")) {
          const s = window.getComputedStyle(el);
          if (s.position !== "fixed" && s.position !== "sticky")
            continue;
          if (s.display === "none" || s.visibility === "hidden")
            continue;
          const r = el.getBoundingClientRect();
          if (r.top <= 12 && r.width >= cw * 0.5 && r.height > maxTopChrome && r.height < vh * 0.9) {
            maxTopChrome = r.height;
          }
        }
        return {
          landscape_overflow_px: Math.max(0, Math.round(sw - cw)),
          landscape_header_ratio: Number((maxTopChrome / vh).toFixed(3))
        };
      });
    })(), "mobile landscape probe", timeoutMs);
  } catch {
    return null;
  } finally {
    if (original) {
      await withProbeTimeout(page.setViewportSize(original), "mobile viewport restore", Math.min(250, Math.max(1, timeoutMs))).catch(() => {});
    }
  }
}

// src/playwright-audit.ts
var PLAYWRIGHT_DIRNAME = "playwright";
var DESKTOP_VIEWPORT = { width: 1440, height: 900 };
var MOBILE_VIEWPORT = { width: 390, height: 844 };
var PAGE_LOAD_TIMEOUT_MS = 15000;
var SETTLE_TIMEOUT_MS = 4000;
var TRANSITION_DOUBLE_TAKE_MS = 800;
var PHONE_BAR_STEP_TIMEOUT_MS = 2000;
function confirmTransientUnreachable(first, second) {
  const confirmed = new Set(second.map(unreachableKey));
  return first.filter((u) => confirmed.has(unreachableKey(u)));
}
var unreachableKey = (u) => `${u.reason} ${u.name}`;
var MOBILE_OVERFLOW_TOLERANCE_PX = 2;
var IMAGE_CHROME_PATH = "/opt/meta-chromium/chrome";
var SCREENSHOT_FILENAME = "screenshot.png";
var MOBILE_SCREENSHOT_FILENAME = "screenshot-mobile.png";
var FULLPAGE_SCREENSHOT_FILENAME = "screenshot-full.png";
var CAPTURE_MODE_FULL = "full";
var CAPTURE_MODE_DESKTOP_ONLY = "desktop-only";
var CAPTURE_MODE_BLUEPRINT = "blueprint";
var PW_DEFAULT_DISABLED_FEATURES = "AcceptCHFrame,AvoidUnnecessaryBeforeUnloadCheckSync,DestroyProfileOnBrowserClose,DialMediaRouteProvider,GlobalMediaControls,HttpsUpgrades,LensOverlay,MediaRouter,PaintHolding,ThirdPartyStoragePartitioning,Translate,AutoDeElevate";
var CHROME_HARDENING_ARGS = [
  "--disable-sync",
  "--disable-domain-reliability",
  "--disable-component-update",
  "--disable-http2",
  "--disable-quic",
  "--webrtc-ip-handling-policy=disable_non_proxied_udp",
  "--force-webrtc-ip-handling-policy",
  `--disable-features=${PW_DEFAULT_DISABLED_FEATURES},OptimizationHints,OptimizationGuideModelDownloading,AutofillServerCommunication,HatchFortress`
];
var CHROME_PHONE_HOME_BYPASS_HOSTS = [
  "accounts.google.com",
  "www.google.com",
  "clients2.google.com",
  "android.clients.google.com",
  "*.gvt1.com",
  "optimizationguide-pa.googleapis.com",
  "update.googleapis.com",
  "content-autofill.googleapis.com"
];
var CHROME_DNS_BLACKHOLE_IP = "0.0.0.0";
function buildHostResolverRulesArg(proxyServer) {
  if (proxyServer === null) {
    return null;
  }
  let proxyHost;
  try {
    proxyHost = new URL(proxyServer).hostname;
  } catch {
    return null;
  }
  if (proxyHost.length === 0) {
    return null;
  }
  const socks = proxyServer.startsWith("socks5://");
  const rules = [
    `MAP ${proxyHost} ${proxyHost}`,
    ...CHROME_PHONE_HOME_BYPASS_HOSTS.map((host) => `MAP ${host} ${CHROME_DNS_BLACKHOLE_IP}`)
  ];
  if (socks) {
    rules.push("MAP * ~NOTFOUND");
    rules.push("EXCLUDE 127.0.0.1");
    rules.push("EXCLUDE localhost");
  }
  return `--host-resolver-rules=${rules.join(",")}`;
}
var MAX_EXTERNAL_BLOCKED_IMAGE_SAMPLE = 5;
var FAILED_IMAGE_RESPONSE_STATUSES = new Set([401, 403, 404]);
var FAILED_ASSET_RESOURCE_TYPES = new Set([
  "stylesheet",
  "script",
  "font",
  "fetch",
  "xhr",
  "media"
]);
var FAILED_ASSET_MIN_ERROR_STATUS = 400;
var EXPIRING_HOST_SUFFIXES = ["cdninstagram.com", "fbcdn.net"];
var EXPIRING_QUERY_PARAMS = new Set([
  "expires",
  "oe",
  "oh",
  "x-amz-signature",
  "x-amz-credential",
  "x-amz-expires",
  "x-goog-signature",
  "key-pair-id"
]);
function classifyImageSource(rawSrc, ownOrigin) {
  if (typeof rawSrc !== "string" || rawSrc.trim().length === 0) {
    return { unstable: false, reason: null };
  }
  let parsed;
  try {
    parsed = new URL(rawSrc.trim());
  } catch {
    return { unstable: false, reason: null };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { unstable: false, reason: null };
  }
  if (typeof ownOrigin === "string" && ownOrigin.length > 0 && parsed.origin === ownOrigin) {
    return { unstable: false, reason: null };
  }
  const host = parsed.hostname.toLowerCase();
  for (const suffix of EXPIRING_HOST_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) {
      return { unstable: true, reason: `expiring/origin-locked host (${suffix})` };
    }
  }
  for (const key of parsed.searchParams.keys()) {
    if (EXPIRING_QUERY_PARAMS.has(key.toLowerCase())) {
      return { unstable: true, reason: `signed/expiring URL param (${key})` };
    }
  }
  return { unstable: false, reason: null };
}
function classifyMobileOverflow(viewportWidth, scrollWidth, widestSelector) {
  const overflowPx = Math.max(0, Math.round(scrollWidth - viewportWidth));
  const overflows = overflowPx > MOBILE_OVERFLOW_TOLERANCE_PX;
  return {
    viewport_width: Math.round(viewportWidth),
    scroll_width: Math.round(scrollWidth),
    overflow_px: overflowPx,
    widest_selector: overflows ? widestSelector : null,
    verdict: overflows ? "fail" : "pass"
  };
}
var HORIZONTAL_SCROLLER_SLACK_PX = 8;
var HORIZONTAL_SCROLLER_MIN_CLIENT_WIDTH_PX = 80;
var MAX_HORIZONTAL_SCROLLERS = 10;
function classifyHorizontalScrollers(candidates) {
  const out = [];
  for (const candidate of candidates) {
    if (!candidate.visible)
      continue;
    const clientWidth = Math.round(candidate.client_width);
    const scrollWidth = Math.round(candidate.scroll_width);
    if (clientWidth < HORIZONTAL_SCROLLER_MIN_CLIENT_WIDTH_PX)
      continue;
    if (scrollWidth <= clientWidth + HORIZONTAL_SCROLLER_SLACK_PX)
      continue;
    out.push({
      selector: candidate.selector,
      scroll_width: scrollWidth,
      client_width: clientWidth
    });
    if (out.length >= MAX_HORIZONTAL_SCROLLERS)
      break;
  }
  return out;
}
var OBSERVE_QUALITY_PROBES_BUDGET_MS = 1500;
var DEFAULT_QUALITY_PROBE_EVALUATORS = {
  evaluateUiQuality,
  evaluateMobileErgonomics,
  evaluateMobileLandscape,
  evaluateDesktopLayout,
  evaluateAccessibility,
  evaluateRawEmojiGlyphs,
  evaluateBrokenImages,
  evaluateContrast,
  evaluateTabletOverflow
};
async function runViewportQualityProbes(page, isMobile, budgetMs = OBSERVE_QUALITY_PROBES_BUDGET_MS, evaluators = DEFAULT_QUALITY_PROBE_EVALUATORS) {
  const startedAt = performance.now();
  const deadline = startedAt + budgetMs;
  let budgetExpired = false;
  const remainingMs = () => Math.max(0, Math.floor(deadline - performance.now()));
  const partial = {
    complete: false,
    timed_out: false,
    probes_ms: 0
  };
  const run = async () => {
    if (isMobile) {
      const readBudget = remainingMs();
      if (budgetExpired || readBudget <= 0) {
        return {
          ...partial,
          complete: false,
          timed_out: true,
          probes_ms: performance.now() - startedAt
        };
      }
      const [uiLeads, mobileErg] = await Promise.all([
        evaluators.evaluateUiQuality(page, readBudget).catch(() => null),
        evaluators.evaluateMobileErgonomics(page, readBudget).catch(() => null)
      ]);
      if (uiLeads !== null) {
        partial.ui_alignment_leads_count = uiLeads.length;
      }
      if (mobileErg !== null) {
        partial.mobile_small_text_count = mobileErg.small_text.length;
        partial.mobile_small_targets_count = mobileErg.small_targets.length;
      }
      let landscape = null;
      const landscapeBudget = remainingMs();
      if (!budgetExpired && landscapeBudget > 0) {
        landscape = await evaluators.evaluateMobileLandscape(page, landscapeBudget).catch(() => null);
        if (landscape !== null) {
          partial.landscape_overflow_px = landscape.landscape_overflow_px;
          partial.landscape_header_ratio_pct = Math.round(landscape.landscape_header_ratio * 100);
        }
      }
      const allSucceeded = uiLeads !== null && mobileErg !== null && landscape !== null;
      const timedOut = budgetExpired || remainingMs() <= 0;
      return {
        ...partial,
        complete: !budgetExpired && allSucceeded,
        timed_out: !allSucceeded && timedOut,
        probes_ms: performance.now() - startedAt
      };
    }
    const readBudget = remainingMs();
    if (budgetExpired || readBudget <= 0) {
      return {
        ...partial,
        complete: false,
        timed_out: true,
        probes_ms: performance.now() - startedAt
      };
    }
    const [uiLeads, desktopLayout, a11y, rawEmojis, brokenLocalImgs, lightContrast] = await Promise.all([
      evaluators.evaluateUiQuality(page, readBudget).catch(() => null),
      evaluators.evaluateDesktopLayout(page, readBudget).catch(() => null),
      evaluators.evaluateAccessibility(page, readBudget).catch(() => null),
      evaluators.evaluateRawEmojiGlyphs(page, readBudget).catch(() => null),
      evaluators.evaluateBrokenImages(page, readBudget).catch(() => null),
      evaluators.evaluateContrast(page, readBudget).catch(() => null)
    ]);
    if (uiLeads !== null) {
      partial.ui_alignment_leads_count = uiLeads.length;
    }
    if (desktopLayout !== null) {
      partial.narrow_column = desktopLayout.narrow_column;
      partial.width_utilization_pct = Math.round(desktopLayout.width_utilization * 100);
      partial.wide_inputs_count = desktopLayout.wide_inputs.length;
    }
    if (a11y !== null) {
      partial.unnamed_controls_count = a11y.unnamed_controls.length;
      partial.unlabeled_inputs_count = a11y.unlabeled_inputs.length;
      partial.hidden_focus_outline_count = a11y.hidden_focus_outline.length;
      partial.clickable_non_semantic_count = a11y.clickable_non_semantic.length;
    }
    if (rawEmojis !== null) {
      partial.raw_emoji_tofu_count = rawEmojis.length;
    }
    if (brokenLocalImgs !== null) {
      partial.broken_local_images_count = brokenLocalImgs.length;
    }
    if (lightContrast !== null) {
      partial.contrast_light_count = lightContrast.length;
    }
    let darkContrast = null;
    const darkBudget = remainingMs();
    if (!budgetExpired && darkBudget > 0) {
      try {
        await withProbeTimeout(page.emulateMedia({ colorScheme: "dark" }), "dark media emulation", darkBudget);
        const rafBudget = remainingMs();
        if (!budgetExpired && rafBudget > 0) {
          await withProbeTimeout(page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())))), "dark contrast frame flush", rafBudget);
        }
        const evalBudget = remainingMs();
        if (!budgetExpired && evalBudget > 0) {
          darkContrast = await evaluators.evaluateContrast(page, evalBudget).catch(() => null);
          if (darkContrast !== null) {
            partial.contrast_dark_count = darkContrast.length;
          }
        }
      } catch {
        darkContrast = null;
      } finally {
        const restoreBudget = Math.min(250, remainingMs());
        if (!budgetExpired && restoreBudget > 0) {
          await withProbeTimeout(page.emulateMedia({ colorScheme: null }), "dark media restore", restoreBudget).catch(() => {});
        }
      }
    }
    let tabletOverflowPx = null;
    const tabletBudget = remainingMs();
    if (!budgetExpired && tabletBudget > 0) {
      tabletOverflowPx = await evaluators.evaluateTabletOverflow(page, tabletBudget).catch(() => null);
      if (tabletOverflowPx !== null) {
        partial.tablet_overflow_px = tabletOverflowPx;
      }
    }
    const allSucceeded = uiLeads !== null && desktopLayout !== null && a11y !== null && rawEmojis !== null && brokenLocalImgs !== null && lightContrast !== null && darkContrast !== null && tabletOverflowPx !== null;
    const timedOut = budgetExpired || remainingMs() <= 0;
    return {
      ...partial,
      complete: !budgetExpired && allSucceeded,
      timed_out: !allSucceeded && timedOut,
      probes_ms: performance.now() - startedAt
    };
  };
  let budgetTimer = null;
  try {
    const probePromise = run().catch(() => ({
      ...partial,
      complete: false,
      timed_out: budgetExpired,
      probes_ms: performance.now() - startedAt
    }));
    const budgetPromise = new Promise((resolve) => {
      budgetTimer = setTimeout(() => {
        budgetExpired = true;
        resolve({
          ...partial,
          complete: false,
          timed_out: true,
          probes_ms: performance.now() - startedAt
        });
      }, budgetMs);
      budgetTimer.unref?.();
    });
    return await Promise.race([probePromise, budgetPromise]);
  } finally {
    if (budgetTimer !== null)
      clearTimeout(budgetTimer);
  }
}
function assembleQualityProbesTelemetry(desktopQuality, mobileQuality, mobileInScope, probesRanConcurrently) {
  const dq = desktopQuality;
  const mq = mobileInScope ? mobileQuality : null;
  const desktopComplete = dq?.complete === true;
  const mobileComplete = mobileInScope && mq?.complete === true;
  const probesMeasured = desktopComplete && (!mobileInScope || mobileComplete);
  const probesTimedOut = dq?.timed_out === true || mq?.timed_out === true;
  const probesMs = Math.round(probesRanConcurrently ? Math.max(dq?.probes_ms ?? 0, mq?.probes_ms ?? 0) : (dq?.probes_ms ?? 0) + (mq?.probes_ms ?? 0));
  const telemetry = {
    probes_measured: probesMeasured,
    probes_desktop_complete: desktopComplete,
    probes_mobile_complete: mobileComplete,
    probes_timed_out: probesTimedOut,
    probes_surfaced: false,
    probes_ms: probesMs
  };
  if (dq?.contrast_light_count !== undefined) {
    telemetry.contrast_light_count = dq.contrast_light_count;
  }
  if (dq?.contrast_dark_count !== undefined) {
    telemetry.contrast_dark_count = dq.contrast_dark_count;
  }
  if (mq?.mobile_small_text_count !== undefined) {
    telemetry.mobile_small_text_count = mq.mobile_small_text_count;
  }
  if (mq?.mobile_small_targets_count !== undefined) {
    telemetry.mobile_small_targets_count = mq.mobile_small_targets_count;
  }
  if (dq?.unnamed_controls_count !== undefined) {
    telemetry.unnamed_controls_count = dq.unnamed_controls_count;
  }
  if (dq?.unlabeled_inputs_count !== undefined) {
    telemetry.unlabeled_inputs_count = dq.unlabeled_inputs_count;
  }
  if (dq?.hidden_focus_outline_count !== undefined) {
    telemetry.hidden_focus_outline_count = dq.hidden_focus_outline_count;
  }
  if (dq?.broken_local_images_count !== undefined) {
    telemetry.broken_local_images_count = dq.broken_local_images_count;
  }
  if (dq?.narrow_column !== undefined) {
    telemetry.narrow_column = dq.narrow_column;
  }
  if (dq?.width_utilization_pct !== undefined) {
    telemetry.width_utilization_pct = dq.width_utilization_pct;
  }
  if (dq?.wide_inputs_count !== undefined) {
    telemetry.wide_inputs_count = dq.wide_inputs_count;
  }
  if (dq?.raw_emoji_tofu_count !== undefined) {
    telemetry.raw_emoji_tofu_count = dq.raw_emoji_tofu_count;
  }
  if (dq?.clickable_non_semantic_count !== undefined) {
    telemetry.clickable_non_semantic_count = dq.clickable_non_semantic_count;
  }
  if (dq?.tablet_overflow_px !== undefined) {
    telemetry.tablet_overflow_px = dq.tablet_overflow_px;
  }
  if (mq?.landscape_overflow_px !== undefined) {
    telemetry.landscape_overflow_px = mq.landscape_overflow_px;
  }
  if (mq?.landscape_header_ratio_pct !== undefined) {
    telemetry.landscape_header_ratio_pct = mq.landscape_header_ratio_pct;
  }
  if (dq?.ui_alignment_leads_count !== undefined && (!mobileInScope || mq?.ui_alignment_leads_count !== undefined)) {
    telemetry.ui_alignment_leads_count = dq.ui_alignment_leads_count + (mq?.ui_alignment_leads_count ?? 0);
  }
  if (telemetry.contrast_light_count !== undefined && telemetry.contrast_dark_count !== undefined && telemetry.mobile_small_text_count !== undefined && telemetry.mobile_small_targets_count !== undefined && telemetry.unnamed_controls_count !== undefined && telemetry.unlabeled_inputs_count !== undefined && telemetry.hidden_focus_outline_count !== undefined && telemetry.broken_local_images_count !== undefined) {
    telemetry.blocking_defect_count = telemetry.contrast_light_count + telemetry.contrast_dark_count + telemetry.mobile_small_text_count + telemetry.mobile_small_targets_count + telemetry.unnamed_controls_count + telemetry.unlabeled_inputs_count + telemetry.hidden_focus_outline_count + telemetry.broken_local_images_count;
  }
  return telemetry;
}
var MAX_LOGGED_BLOCKED_REQUESTS = 20;
var MAX_LOGGED_CONSOLE_ERRORS = 20;
var MAX_LOGGED_CONSOLE_WARNINGS = 20;
var MAX_LOGGED_BROKEN_ASSETS = 20;
var MAX_LOGGED_TEXT_ISSUES = 10;
var MAX_EXTERNAL_REQUESTS = 40;
var MAX_EXTERNAL_GENERIC_REQUESTS = 32;
var MAX_EXTERNAL_REQUEST_URL_CHARS = 2048;
var MAX_EXTERNAL_REQUEST_BODY_CHARS = 1024;
var MAX_EXTERNAL_REQUEST_HEADERS = 12;
var MAX_EXTERNAL_REQUEST_HEADER_NAME_CHARS = 128;
var MAX_EXTERNAL_REQUEST_HEADER_VALUE_CHARS = 256;
function sliceCodepointSafe(text, max) {
  let cut = text.slice(0, max);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 55296 && last <= 56319) {
    cut = cut.slice(0, -1);
  }
  return cut;
}
var EXTERNAL_REQUEST_BOILERPLATE_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "cache-control",
  "connection",
  "content-length",
  "host",
  "origin",
  "pragma",
  "priority",
  "upgrade-insecure-requests",
  "user-agent"
]);
var CHROMIUM_GENERATED_HEADER_PREFIXES = [
  "sec-ch-",
  "sec-fetch-",
  "sec-websocket-"
];
function isDataBearingRequest(method, resourceType) {
  const verb = method.toUpperCase();
  return verb !== "GET" && verb !== "HEAD" || resourceType === "websocket" || resourceType === "popup";
}
function newExternalRequestLog() {
  return {
    requests: [],
    seen: new Set,
    dropped: 0,
    dropped_data_bearing: 0,
    generic: 0
  };
}
function recordExternalRequest(log, request, daemonOrigin) {
  const body = request.postData ?? undefined;
  let truncated = false;
  const kept = {};
  let keptCount = 0;
  for (const [rawName, value] of Object.entries(request.headers ?? {})) {
    if (keptCount >= MAX_EXTERNAL_REQUEST_HEADERS) {
      truncated = true;
      break;
    }
    const name = rawName.toLowerCase();
    if (name.startsWith(":"))
      continue;
    if (CHROMIUM_GENERATED_HEADER_PREFIXES.some((p) => name.startsWith(p)))
      continue;
    if (name === "referer") {
      const refererOrigin = safeOrigin(value);
      if (refererOrigin === null || refererOrigin === daemonOrigin)
        continue;
    } else if (EXTERNAL_REQUEST_BOILERPLATE_HEADERS.has(name)) {
      continue;
    }
    if (name.length > MAX_EXTERNAL_REQUEST_HEADER_NAME_CHARS) {
      truncated = true;
      continue;
    }
    if (value.length > MAX_EXTERNAL_REQUEST_HEADER_VALUE_CHARS) {
      kept[name] = sliceCodepointSafe(value, MAX_EXTERNAL_REQUEST_HEADER_VALUE_CHARS);
      truncated = true;
    } else {
      kept[name] = value;
    }
    keptCount += 1;
  }
  const headerKey = Object.entries(kept).map(([name, value]) => `${name}=${value.slice(0, 64)}`).sort().join(" ");
  const key = `${request.method} ${request.resourceType} ${request.url.slice(0, MAX_EXTERNAL_REQUEST_URL_CHARS * 2)} ${body === undefined ? "" : body.slice(0, MAX_EXTERNAL_REQUEST_BODY_CHARS)} ${headerKey}`;
  if (log.seen.has(key))
    return;
  log.seen.add(key);
  const dataBearing = isDataBearingRequest(request.method, request.resourceType);
  const atTotalCap = log.requests.length >= MAX_EXTERNAL_REQUESTS;
  if (atTotalCap || !dataBearing && log.generic >= MAX_EXTERNAL_GENERIC_REQUESTS) {
    log.dropped += 1;
    if (dataBearing) {
      log.dropped_data_bearing += 1;
    }
    return;
  }
  let url = request.url;
  if (url.length > MAX_EXTERNAL_REQUEST_URL_CHARS) {
    url = sliceCodepointSafe(url, MAX_EXTERNAL_REQUEST_URL_CHARS);
    truncated = true;
  }
  const entry = {
    url,
    method: request.method,
    resource_type: request.resourceType
  };
  if (body !== undefined && body.length > 0) {
    if (body.length > MAX_EXTERNAL_REQUEST_BODY_CHARS) {
      entry.post_data = sliceCodepointSafe(body, MAX_EXTERNAL_REQUEST_BODY_CHARS);
      truncated = true;
    } else {
      entry.post_data = body;
    }
  }
  if (keptCount > 0) {
    entry.headers = kept;
  }
  if (truncated) {
    entry.truncated = true;
  }
  if (!dataBearing) {
    log.generic += 1;
  }
  log.requests.push(entry);
}
function safeOrigin(requestUrl) {
  try {
    return new URL(requestUrl).origin;
  } catch {
    return null;
  }
}
function formatConsoleLine(prefix, text, locationUrl) {
  const trimmed = locationUrl.trim();
  if (trimmed.length === 0 || text.includes(trimmed)) {
    return `${prefix}: ${text}`;
  }
  return `${prefix}: ${text} (${trimmed})`;
}
function formatConsoleError(text, locationUrl) {
  return formatConsoleLine("console.error", text, locationUrl);
}
function formatConsoleWarning(text, locationUrl) {
  return formatConsoleLine("console.warn", text, locationUrl);
}
var HIGH_PRIORITY_WARNING_PATTERNS = [
  "hydrat",
  "did not match",
  "should have a unique",
  "deprecat",
  "content security policy",
  "preloaded using link preload",
  "either width or height",
  "aspect ratio"
];
function isHighPriorityWarning(text) {
  const lowered = text.toLowerCase();
  return HIGH_PRIORITY_WARNING_PATTERNS.some((pattern) => lowered.includes(pattern));
}
var MAX_ARIA_SNAPSHOT_CHARS = 20000;
function capAriaSnapshot(snapshot) {
  if (snapshot === null || snapshot.length <= MAX_ARIA_SNAPSHOT_CHARS) {
    return snapshot;
  }
  return `${snapshot.slice(0, MAX_ARIA_SNAPSHOT_CHARS)}
\u2026 (aria snapshot truncated at ${MAX_ARIA_SNAPSHOT_CHARS} chars)`;
}
var DOCUMENT_TEXT_FILENAME = "document-text.txt";
var MAX_DOCUMENT_TEXT_CHARS = 120000;
async function extractDocumentText(page) {
  return page.evaluate((maxChars) => {
    const SKIP = new Set([
      "SCRIPT",
      "STYLE",
      "NOSCRIPT",
      "TEMPLATE",
      "SVG",
      "CANVAS",
      "VIDEO",
      "AUDIO",
      "IFRAME",
      "OBJECT",
      "EMBED",
      "HEAD",
      "LINK",
      "META"
    ]);
    const INLINE_DISPLAY = new Set(["inline", "inline-block", "inline-flex", "inline-grid", "contents"]);
    const lines = [];
    let total = 0;
    let truncated = false;
    let inline = [];
    let prefix = "";
    let hiddenRun = false;
    const emit = (line, hidden) => {
      const text = line.replace(/[\s\u00a0]+/g, " ").trim();
      if (!text)
        return;
      const full = (hidden ? "[hidden] " : "") + text;
      if (total + full.length + 1 > maxChars) {
        truncated = true;
        return;
      }
      lines.push(full);
      total += full.length + 1;
    };
    const flush = () => {
      if (inline.length)
        emit(prefix + inline.join(""), hiddenRun);
      inline = [];
      prefix = "";
    };
    const isHidden = (el) => {
      if (el.hidden || el.getAttribute("aria-hidden") === "true")
        return true;
      const style = getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden")
        return true;
      return style.display !== "contents" && !el.checkVisibility();
    };
    const compact = (text) => (text || "").replace(/[\s\u00a0]+/g, " ").trim();
    const walk = (node, hidden) => {
      if (truncated)
        return;
      if (node.nodeType === Node.TEXT_NODE) {
        inline.push(node.nodeValue || "");
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE)
        return;
      const el = node;
      const tag = el.tagName;
      if (SKIP.has(tag))
        return;
      const hiddenHere = hidden || isHidden(el);
      if (tag === "IMG") {
        inline.push(` [image: ${compact(el.getAttribute("alt")) || "no alt text"}] `);
        return;
      }
      if (tag === "BR") {
        inline.push(" ");
        return;
      }
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        flush();
        const input = el;
        const label = compact(input.getAttribute("aria-label") || input.getAttribute("placeholder") || input.getAttribute("name"));
        let value = "";
        if (tag === "SELECT") {
          value = Array.from(el.options).map((option) => option.selected ? `${compact(option.text)}*` : compact(option.text)).join(" | ");
        } else if (input.type !== "password") {
          value = compact(input.value);
        }
        const kind = tag === "INPUT" ? `input ${input.type}` : tag.toLowerCase();
        emit(`[${kind}: ${label}${value ? ` = ${value}` : ""}]`, hiddenHere);
        return;
      }
      if (tag === "HR") {
        flush();
        emit("---", hiddenHere);
        return;
      }
      if (tag === "TR") {
        flush();
        const collectCellText = (cellNode, parts) => {
          if (cellNode.nodeType === Node.TEXT_NODE) {
            parts.push(cellNode.nodeValue || "");
            return;
          }
          if (cellNode.nodeType !== Node.ELEMENT_NODE)
            return;
          const cellEl = cellNode;
          if (SKIP.has(cellEl.tagName))
            return;
          for (const child of Array.from(cellEl.childNodes)) {
            collectCellText(child, parts);
          }
        };
        const cells = Array.from(el.children).map((cell) => {
          const parts = [];
          collectCellText(cell, parts);
          return compact(parts.join(""));
        });
        emit(cells.join(" | "), hiddenHere);
        return;
      }
      if (tag === "A") {
        for (const child of Array.from(el.childNodes))
          walk(child, hiddenHere);
        const href = (el.getAttribute("href") || "").trim();
        const lowerHref = href.toLowerCase();
        if (href && !href.startsWith("#") && !lowerHref.startsWith("javascript:") && !lowerHref.startsWith("data:") && !lowerHref.startsWith("blob:")) {
          inline.push(` (\u2192 ${href})`);
        }
        return;
      }
      if (tag === "BUTTON") {
        inline.push(" [button: ");
        for (const child of Array.from(el.childNodes))
          walk(child, hiddenHere);
        inline.push("] ");
        return;
      }
      const heading = /^H([1-6])$/.exec(tag);
      const display = getComputedStyle(el).display;
      const block = heading !== null || tag === "LI" || !INLINE_DISPLAY.has(display);
      if (!block) {
        for (const child of Array.from(el.childNodes))
          walk(child, hiddenHere);
        return;
      }
      flush();
      hiddenRun = hiddenHere;
      if (heading)
        prefix = `${"#".repeat(Number(heading[1]))} `;
      else if (tag === "LI")
        prefix = "- ";
      const blockPrefix = prefix;
      for (const child of Array.from(el.childNodes)) {
        walk(child, hiddenHere);
        if (!inline.length)
          prefix = blockPrefix;
      }
      flush();
      hiddenRun = hidden;
    };
    walk(document.body, false);
    flush();
    const visibleWords = (document.body.innerText.match(/\S+/g) ?? []).length;
    return { text: lines.join(`
`), truncated, visibleWords };
  }, MAX_DOCUMENT_TEXT_CHARS);
}
function dedupeBrokenAssets(assets) {
  const seen = new Set;
  const out = [];
  for (const asset of assets) {
    const key = `${asset.url} ${asset.status}`;
    if (seen.has(key))
      continue;
    seen.add(key);
    out.push(asset);
  }
  return out;
}
function isDaemonRootFaviconRequest(locationUrl, daemonOrigin) {
  try {
    const parsed = new URL(locationUrl);
    return parsed.origin === daemonOrigin && parsed.pathname === "/favicon.ico";
  } catch {
    return false;
  }
}
function isAuditRequestAllowed(requestUrl, daemonOrigin, routeSlug) {
  let parsed;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return false;
  }
  if (parsed.origin !== daemonOrigin)
    return true;
  const spacePrefix = `/spaces/v2/${routeSlug}/`;
  const spaceExact = `/spaces/v2/${routeSlug}`;
  return parsed.pathname === spaceExact || parsed.pathname.startsWith(spacePrefix);
}
function rewriteLegacyAuditBlobUrl(requestUrl, daemonOrigin, canonicalSlug, routeSlug, transport) {
  let parsed;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return null;
  }
  const canonicalPrefix = `/spaces/v2/${canonicalSlug}/blobs/`;
  if (parsed.origin !== daemonOrigin || !parsed.pathname.startsWith(canonicalPrefix)) {
    return null;
  }
  const key = parsed.pathname.slice(canonicalPrefix.length);
  parsed.pathname = transport === "local" ? `/spaces/v2/${routeSlug}/blobs/${key}` : `/spaces/v2/${routeSlug}/spaces/v2/${canonicalSlug}/blobs/${key}`;
  return parsed.toString();
}
function parseArgs(argv) {
  const args = new Map;
  let skipInstall = false;
  let egressLockdown = false;
  let observeQualityProbes = false;
  for (const raw of argv) {
    if (raw === "--skip-install") {
      skipInstall = true;
      continue;
    }
    if (raw === "--egress-lockdown") {
      egressLockdown = true;
      continue;
    }
    if (raw === "--quality-probes-observe") {
      observeQualityProbes = true;
      continue;
    }
    const eq = raw.indexOf("=");
    if (eq < 0 || !raw.startsWith("--"))
      continue;
    args.set(raw.slice(2, eq), raw.slice(eq + 1));
  }
  const slug = args.get("slug")?.trim();
  const routeSlug = args.get("route-slug")?.trim();
  const spaceDir = args.get("space-dir")?.trim();
  const url = args.get("url")?.trim();
  if (!slug || !routeSlug || !spaceDir || !url) {
    throw new Error("playwright-audit: --slug, --route-slug, --space-dir, and --url are required");
  }
  const outputDir = args.get("output-dir")?.trim() || join3(spaceDir, ".space-build", PLAYWRIGHT_DIRNAME);
  const proxyRaw = args.get("proxy-server")?.trim();
  const proxyServer = proxyRaw && proxyRaw.length > 0 ? proxyRaw : null;
  const sessionRaw = args.get("audit-session")?.trim();
  const auditSessionId = sessionRaw && sessionRaw.length > 0 ? sessionRaw : null;
  const proxyAuthUserRaw = args.get("proxy-auth-username")?.trim();
  const proxyAuthUsername = proxyAuthUserRaw && proxyAuthUserRaw.length > 0 ? proxyAuthUserRaw : null;
  const captureMode = parseCaptureMode(args.get("capture"));
  const mobileScale = parseMobileScale(args.get("mobile-scale"));
  const targets = (args.get("targets") ?? "").split(",").map((target) => target.trim()).filter((target) => target.length > 0);
  const targetViews = targetViewSpecs(targets, normalizeWidgetId(args.get("widget-id")));
  return {
    slug,
    routeSlug,
    spaceDir,
    sandboxApiSocket: args.get("sandbox-api-socket")?.trim() || null,
    outputDir,
    url,
    skipInstall,
    captureMode,
    mobileScale,
    targetViews,
    notaryToken: null,
    auditSessionId,
    proxyServer,
    proxyAuthToken: null,
    proxyAuthUsername,
    transport: null,
    egressLockdown,
    observeQualityProbes
  };
}
function parseCaptureMode(rawValue) {
  const raw = rawValue?.trim();
  if (!raw || raw === CAPTURE_MODE_FULL) {
    return CAPTURE_MODE_FULL;
  }
  if (raw === CAPTURE_MODE_DESKTOP_ONLY) {
    return CAPTURE_MODE_DESKTOP_ONLY;
  }
  if (raw === CAPTURE_MODE_BLUEPRINT) {
    return CAPTURE_MODE_BLUEPRINT;
  }
  throw new Error(`playwright-audit: --capture must be ${CAPTURE_MODE_FULL}, ${CAPTURE_MODE_DESKTOP_ONLY} or ${CAPTURE_MODE_BLUEPRINT}`);
}
function parseMobileScale(rawValue) {
  const raw = rawValue?.trim();
  if (!raw) {
    return 3;
  }
  const parsed = Number(raw);
  if (parsed === 1 || parsed === 2 || parsed === 3) {
    return parsed;
  }
  throw new Error("playwright-audit: --mobile-scale must be 1, 2, or 3");
}
async function readAuditTokensFromStdin() {
  return new Promise((resolve) => {
    let buf = "";
    let settled = false;
    const settle = () => {
      if (settled)
        return;
      settled = true;
      try {
        process.stdin.pause();
      } catch {}
      const lines = buf.split(`
`);
      const notaryLine = (lines[0] ?? "").trim();
      const proxyLine = (lines[1] ?? "").trim();
      resolve({
        notaryToken: notaryLine.startsWith("endorsement.") ? notaryLine : null,
        proxyAuthToken: proxyLine.length > 0 ? proxyLine : null
      });
    };
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      buf += String(chunk);
      if (buf.split(`
`).length >= 3) {
        settle();
      }
    });
    process.stdin.on("end", settle);
    process.stdin.on("error", settle);
  });
}
async function detectBlockedAffordances(page) {
  try {
    const raw = await page.evaluate(() => {
      const out = [];
      const seen = new Set;
      const add = (kind, detail) => {
        const key = kind + "|" + detail;
        if (!seen.has(key)) {
          seen.add(key);
          out.push({ kind, detail });
        }
      };
      let inline = "";
      for (const s of Array.from(document.querySelectorAll("script:not([src])"))) {
        inline += `
` + (s.textContent || "");
      }
      if (/\bwindow\.print\s*\(|[^.\w]print\s*\(\s*\)/.test(inline))
        add("print", "window.print() in page script");
      if (/\b(alert|confirm|prompt)\s*\(/.test(inline))
        add("dialog", "alert()/confirm()/prompt() in page script");
      if (/navigator\.share\s*\(|navigator\.clipboard/.test(inline) && /location\.(href|origin)|document\.URL/.test(inline))
        add("self_url_share", "copies the page's own URL (location.href) in page script");
      const controls = Array.from(document.querySelectorAll('button, a[role="button"], [role="button"], input[type="button"], input[type="submit"]'));
      for (const el of controls) {
        const label = ((el.textContent || "") + " " + (el.getAttribute("aria-label") || "")).replace(/\s+/g, " ").trim().toLowerCase();
        if (!label)
          continue;
        const short = label.slice(0, 40);
        if (/\bprint\b|save as pdf/.test(label))
          add("print", `control labeled "${short}"`);
        else if (/share this page|copy link|copy url|share link/.test(label))
          add("self_url_share", `control labeled "${short}"`);
      }
      return out;
    });
    return raw.map((a) => ({ kind: a.kind, detail: a.detail }));
  } catch {
    return [];
  }
}
function emptyReport(args) {
  return {
    ok: true,
    url: args.url,
    duration_ms: 0,
    output_dir: args.outputDir,
    nav_status: null,
    viewports: {
      desktop: { ...DESKTOP_VIEWPORT, screenshot_path: null, fullpage_screenshot_path: null },
      mobile: { ...MOBILE_VIEWPORT, screenshot_path: null }
    },
    targets: null,
    mobile_layout: null,
    horizontal_scrollers: [],
    unreachable_controls: { desktop: [], mobile: [] },
    clipped: { desktop: [], mobile: [] },
    images: {
      total: 0,
      broken: [],
      duplicate: [],
      unstable: [],
      failed_requests: [],
      external_blocked: { count: 0, sample: [] },
      sample_urls: [],
      verdict: "pass"
    },
    text_issues: [],
    console_errors: [],
    console_warnings: [],
    external_fetch_failures: 0,
    external_fetch_failure_samples: [],
    blocked_requests: [],
    external_requests: [],
    external_requests_dropped: 0,
    external_requests_dropped_data_bearing: 0,
    transport_ledger_active: false,
    egress_lockdown: args.egressLockdown,
    transport_connections: [],
    transport_udp_attempts: 0,
    transport_overflow: 0,
    unexplained_transport_hosts: [],
    broken_assets: [],
    blocked_affordances: [],
    interactive_nodes: 0,
    aria_snapshot: null,
    document_text: null,
    audit_session_id: args.auditSessionId,
    readiness: { desktop: null, mobile: null },
    color_scheme: null
  };
}
function resolveBundledPlaywrightCli() {
  const here = dirname(fileURLToPath(import.meta.url));
  return join3(here, "node_modules", "playwright", "cli.js");
}
function findSystemChrome(platform = process.platform, imageChromePath = IMAGE_CHROME_PATH) {
  try {
    for (let entry = imageChromePath;; entry = dirname(entry)) {
      try {
        lstatSync(entry);
      } catch (err) {
        if (err.code === "ENOENT" && dirname(entry) !== entry) {
          continue;
        }
        throw err;
      }
      statSync(entry);
      if (entry !== imageChromePath) {
        if (platform !== "linux")
          return null;
        throw new Error("HBI-provided Chromium is missing");
      }
      break;
    }
    if (!statSync(imageChromePath).isFile()) {
      throw new Error(`HBI-provided Chromium is not a regular file: ${imageChromePath}`);
    }
    accessSync(imageChromePath, fsConstants.R_OK | fsConstants.X_OK);
    return imageChromePath;
  } catch (err) {
    throw new Error(`required HBI-provided Chromium unavailable at ${imageChromePath}`, { cause: err });
  }
}
async function ensureChromium() {
  if (findSystemChrome() !== null)
    return;
  const cli = resolveBundledPlaywrightCli();
  if (!existsSync(cli)) {
    throw new Error(`bundled playwright cli not found at ${cli}`);
  }
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["run", cli, "install", "chromium"], {
      stdio: ["ignore", "pipe", "pipe"]
    });
    let stderr = "";
    child.stderr?.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`playwright install chromium exited ${code}: ${stderr.trim()}`));
      }
    });
  });
}
async function loadPlaywright() {
  const mod = await import("playwright");
  return mod;
}
function dedupeAndSample(urls) {
  const counts = new Map;
  for (const u of urls)
    counts.set(u, (counts.get(u) ?? 0) + 1);
  const duplicate = [];
  const sample_urls = [];
  let sampleBudget = 6;
  for (const [src, count] of counts.entries()) {
    if (count > 1)
      duplicate.push({ src, count });
    if (sampleBudget > 0) {
      sample_urls.push(src);
      sampleBudget -= 1;
    }
  }
  return { duplicate, sample_urls };
}
var MAX_IMAGE_SAMPLE = 12;
function isSvgSource(src) {
  try {
    return new URL(src, "http://_local_").pathname.toLowerCase().endsWith(".svg");
  } catch {
    return (src.toLowerCase().split("?")[0] ?? src.toLowerCase()).endsWith(".svg");
  }
}
function summarizeImages(rawImages, failedResponses, ownOrigin, egressLockdown = false) {
  const failed = [];
  for (const failure of failedResponses) {
    if (!failure || typeof failure.url !== "string" || failure.url.length === 0)
      continue;
    if (failed.length < MAX_IMAGE_SAMPLE) {
      failed.push({ url: failure.url, status: failure.status });
    }
  }
  const broken = [];
  const unstable = [];
  const unstableSeen = new Set;
  const externalBlocked = [];
  let externalBlockedCount = 0;
  const sources = [];
  for (const img of rawImages) {
    if (!img.src)
      continue;
    sources.push(img.src);
    if (img.complete && (img.nw === 0 || img.nh === 0) && !isSvgSource(img.src)) {
      const srcOrigin = safeOrigin(img.src);
      const external = egressLockdown && typeof ownOrigin === "string" && ownOrigin.length > 0 && /^https?:/i.test(img.src) && srcOrigin !== null && srcOrigin !== "null" && srcOrigin !== ownOrigin;
      if (external) {
        externalBlockedCount += 1;
        if (externalBlocked.length < MAX_EXTERNAL_BLOCKED_IMAGE_SAMPLE) {
          externalBlocked.push(img.src);
        }
      } else {
        broken.push({ src: img.src, alt: img.alt, reason: "not_loaded_or_zero_size" });
      }
    }
    const classification = classifyImageSource(img.src, ownOrigin);
    if (classification.unstable && classification.reason && !unstableSeen.has(img.src)) {
      unstableSeen.add(img.src);
      if (unstable.length < MAX_IMAGE_SAMPLE) {
        unstable.push({ src: img.src, reason: classification.reason });
      }
    }
  }
  const { duplicate, sample_urls } = dedupeAndSample(sources);
  const verdict = broken.length > 0 || unstable.length > 0 ? "fail" : "pass";
  return {
    total: rawImages.length,
    broken,
    duplicate,
    unstable,
    failed_requests: failed,
    external_blocked: { count: externalBlockedCount, sample: externalBlocked },
    sample_urls,
    verdict
  };
}
var CHROMIUM_SANDBOX_LAUNCHER = "/opt/hatch/bin/hatch-chromium-sandbox";
var SANDBOX_PROXY_SPEC = /^(socks5|http):(\/(?!\/).*)$/;
function chromiumSandboxed(platform = process.platform) {
  return platform === "linux";
}
function buildLaunchOptions(executablePath, proxyServer, proxyAuthToken, _proxyAuthUsername, sandboxReadPaths = [], platform = process.platform) {
  if (platform === "linux" && executablePath !== IMAGE_CHROME_PATH) {
    throw new Error(`Linux artifact rendering requires ${IMAGE_CHROME_PATH}`);
  }
  const sandboxed = chromiumSandboxed(platform);
  let sandboxProxy = null;
  if (sandboxed && proxyServer !== null) {
    sandboxProxy = proxyServer.match(SANDBOX_PROXY_SPEC);
    if (sandboxProxy === null) {
      throw new Error("sandboxed Chromium reaches its proxy only through a unix socket");
    }
  }
  const launchOptions = {
    headless: true,
    args: [...CHROME_HARDENING_ARGS]
  };
  const hostResolverRulesArg = buildHostResolverRulesArg(sandboxProxy === null ? proxyServer : `${sandboxProxy[1]}://127.0.0.1`);
  if (hostResolverRulesArg !== null) {
    launchOptions.args = [...launchOptions.args ?? [], hostResolverRulesArg];
  }
  if (executablePath !== null) {
    launchOptions.executablePath = sandboxed ? CHROMIUM_SANDBOX_LAUNCHER : executablePath;
  }
  if (sandboxed) {
    launchOptions.chromiumSandbox = true;
    launchOptions.args = [
      ...launchOptions.args ?? [],
      ...sandboxReadPaths.map((path) => `--hatch-sandbox-read=${path}`)
    ];
  }
  if (executablePath === "/opt/meta-chromium/chrome") {
    const policyPath = "/var/lib/hatch-browser/rootfs-base/usr/share/hatch/chromium/webgl-allowed-domains.txt";
    let policy = null;
    try {
      policy = fs.readFileSync(policyPath);
    } catch (err) {
      if (err.code !== "ENOENT")
        throw err;
    }
    if (policy !== null) {
      launchOptions.args = [
        ...launchOptions.args ?? [],
        `--hatch-webgl-allowed-domains-file=${policyPath}`,
        `--hatch-webgl-allowed-domains-sha256=${createHash2("sha256").update(policy).digest("hex")}`
      ];
    }
  }
  if (proxyServer !== null) {
    if (proxyAuthToken !== null) {
      throw new Error("proxy auth token must be injected by the transport ledger, not passed to Chromium");
    }
    const bypass = CHROME_PHONE_HOME_BYPASS_HOSTS.join(",");
    if (sandboxProxy !== null) {
      launchOptions.args = [
        ...launchOptions.args ?? [],
        `--hatch-sandbox-proxy=${proxyServer}`,
        `--proxy-bypass-list=${[...CHROME_PHONE_HOME_BYPASS_HOSTS, "<-loopback>"].join(";")}`
      ];
    } else {
      launchOptions.proxy = { server: proxyServer, bypass };
    }
  }
  return launchOptions;
}
function isExternalFetchFailure(text, locationUrl, daemonOrigin) {
  if (!/net::ERR_[A-Z_]+/.test(text) && !/failed to load resource/i.test(text)) {
    return false;
  }
  const candidates = [locationUrl, ...text.match(/https?:\/\/[^\s"')]+/g) ?? []];
  return candidates.some((candidate) => {
    if (!/^https?:\/\//i.test(candidate))
      return false;
    const origin = safeOrigin(candidate);
    return origin !== null && origin !== "null" && origin !== daemonOrigin;
  });
}
var MAX_EXTERNAL_FETCH_FAILURE_SAMPLES = 5;
function installPageDiagnostics(page, consoleErrors, failedImageResponses, daemonOrigin, consoleWarnings = [], brokenAssets = [], externalFetchFailures = {
  count: 0,
  samples: []
}, egressLockdown = false, isFrozen) {
  page.on("pageerror", (err) => {
    if (isFrozen?.())
      return;
    if (consoleErrors.length >= MAX_LOGGED_CONSOLE_ERRORS)
      return;
    consoleErrors.push(`pageerror: ${err.message}`);
  });
  page.on("console", (msg) => {
    if (isFrozen?.())
      return;
    const type = msg.type();
    const locationUrl = msg.location().url;
    if (type === "error") {
      if (isDaemonRootFaviconRequest(locationUrl, daemonOrigin))
        return;
      const text = msg.text();
      if (egressLockdown && isExternalFetchFailure(text, locationUrl, daemonOrigin)) {
        externalFetchFailures.count += 1;
        if (externalFetchFailures.samples.length < MAX_EXTERNAL_FETCH_FAILURE_SAMPLES) {
          externalFetchFailures.samples.push(formatConsoleError(text, locationUrl));
        }
        return;
      }
      if (consoleErrors.length >= MAX_LOGGED_CONSOLE_ERRORS)
        return;
      consoleErrors.push(formatConsoleError(text, locationUrl));
      return;
    }
    if (type === "warning") {
      if (consoleWarnings.length >= MAX_LOGGED_CONSOLE_WARNINGS)
        return;
      const text = msg.text();
      if (!isHighPriorityWarning(text))
        return;
      consoleWarnings.push(formatConsoleWarning(text, locationUrl));
    }
  });
  page.on("response", (response) => {
    if (isFrozen?.())
      return;
    try {
      const resourceType = response.request().resourceType();
      const status = response.status();
      if (resourceType === "image") {
        if (FAILED_IMAGE_RESPONSE_STATUSES.has(status)) {
          failedImageResponses.push({ url: response.url(), status });
        }
        return;
      }
      if (FAILED_ASSET_RESOURCE_TYPES.has(resourceType) && status >= FAILED_ASSET_MIN_ERROR_STATUS && brokenAssets.length < MAX_LOGGED_BROKEN_ASSETS) {
        brokenAssets.push({
          url: response.url(),
          status,
          resource_type: resourceType
        });
      }
    } catch {}
  });
}
var ROUTED_CONTEXTS = new WeakSet;
async function attachAuditNetworkPolicy(page, url, canonicalSlug, routeSlug, notaryToken, auditSessionId, blockedRequests, externalRequests, sandboxApiSocket = null, onTransportFailure, isProbeWindowActive) {
  const daemonOrigin = new URL(url).origin;
  const daemonHost = new URL(url).host;
  const context = page.context();
  if (ROUTED_CONTEXTS.has(context)) {
    return daemonOrigin;
  }
  ROUTED_CONTEXTS.add(context);
  const localRequests = new AbortController;
  context.on("close", () => localRequests.abort());
  const recordWebSockets = (target) => {
    target.on("websocket", (ws) => {
      const wsUrl = ws.url();
      let wsHost = null;
      try {
        wsHost = new URL(wsUrl).host;
      } catch {
        wsHost = null;
      }
      if (wsHost !== null && wsHost !== daemonHost) {
        recordExternalRequest(externalRequests, { url: wsUrl, method: "GET", resourceType: "websocket" }, daemonOrigin);
      }
    });
  };
  recordWebSockets(page);
  context.on("page", (popup) => {
    recordWebSockets(popup);
    let recorded = false;
    const recordPopupUrl = () => {
      if (recorded)
        return;
      const popupUrl = popup.url();
      if (popupUrl.length === 0 || popupUrl === "about:blank")
        return;
      const origin = safeOrigin(popupUrl);
      if (origin === null || origin === daemonOrigin)
        return;
      recorded = true;
      recordExternalRequest(externalRequests, { url: popupUrl, method: "GET", resourceType: "popup" }, daemonOrigin);
    };
    try {
      recordPopupUrl();
      popup.on("framenavigated", recordPopupUrl);
      popup.on("domcontentloaded", recordPopupUrl);
    } catch {}
  });
  await context.route("**/*", async (route) => {
    if (isProbeWindowActive?.()) {
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    const req = route.request();
    const reqUrl = req.url();
    const requestOrigin = safeOrigin(reqUrl);
    if (requestOrigin !== null && requestOrigin !== daemonOrigin) {
      recordExternalRequest(externalRequests, {
        url: reqUrl,
        method: req.method(),
        resourceType: req.resourceType(),
        headers: req.headers(),
        postData: req.postData()
      }, daemonOrigin);
    }
    const rewrittenBlobUrl = rewriteLegacyAuditBlobUrl(reqUrl, daemonOrigin, canonicalSlug, routeSlug, sandboxApiSocket !== null ? "local" : "notary");
    if (rewrittenBlobUrl === null && !isAuditRequestAllowed(reqUrl, daemonOrigin, routeSlug)) {
      if (blockedRequests.length < MAX_LOGGED_BLOCKED_REQUESTS) {
        blockedRequests.push(reqUrl);
      }
      await route.abort("blockedbyclient");
      return;
    }
    if (sandboxApiSocket !== null && requestOrigin === daemonOrigin) {
      await fulfillLocalAuditRequest(route, sandboxApiSocket, rewrittenBlobUrl ?? reqUrl, auditSessionId, localRequests.signal, onTransportFailure);
      return;
    }
    if (notaryToken !== null && safeOrigin(reqUrl) === daemonOrigin) {
      const headers = {
        ...req.headers(),
        authorization: notaryToken
      };
      if (auditSessionId !== null) {
        headers["x-hatch-audit-session"] = auditSessionId;
      }
      const outboundUrl = rewrittenBlobUrl ?? reqUrl;
      const outboundPath = new URL(outboundUrl).pathname;
      if (outboundPath === `/spaces/v2/${routeSlug}/actions_stream`) {
        await route.continue({
          headers,
          ...rewrittenBlobUrl === null ? {} : { url: outboundUrl }
        });
        return;
      }
      try {
        const response = await route.fetch({
          headers,
          maxRedirects: 0,
          timeout: 0,
          ...rewrittenBlobUrl === null ? {} : { url: outboundUrl }
        });
        await route.fulfill({ response });
      } catch {
        await route.abort("failed").catch(() => {});
      }
      return;
    }
    await route.continue(rewrittenBlobUrl === null ? undefined : { url: rewrittenBlobUrl });
  });
  return daemonOrigin;
}
function logAuditEvent(event, fields = {}) {
  try {
    process.stderr.write(`[spaces-audit] ${event} ${JSON.stringify(fields)}
`);
  } catch {}
}
var navRetriesThisRun = 0;
var mobileOverflowProbeFailed = false;
var phoneBarModeThisRun = null;
function isTransientNavStatus(status) {
  return status !== null && (status >= 500 || status === 429);
}
function isTransientNavError(err) {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (msg.includes("net::err_aborted"))
    return false;
  return msg.includes("timeout") || msg.includes("net::err_") || msg.includes("econnreset") || msg.includes("econnrefused") || msg.includes("socket hang up");
}
async function readBodyText(page) {
  return (await page.evaluate(() => document.body?.innerText ?? "")).trim();
}
function scanTextIssues(bodyText) {
  const issues = [];
  if (bodyText.length === 0) {
    issues.push({ kind: "blank_region", selector: "body" });
  }
  if (/\b(loading|loading\u2026|loading\.\.\.|please wait)\b/i.test(bodyText) && bodyText.length < 80) {
    issues.push({ kind: "loading_stuck", text: bodyText });
  }
  return issues.slice(0, MAX_LOGGED_TEXT_ISSUES);
}
async function collectRawImages(page) {
  return await page.evaluate(() => Array.from(document.querySelectorAll("img")).map((img) => {
    const style = window.getComputedStyle(img);
    const rect = img.getBoundingClientRect();
    return {
      src: img.currentSrc || img.src,
      alt: img.alt ?? "",
      complete: img.complete,
      nw: img.naturalWidth,
      nh: img.naturalHeight,
      hidden: style.display === "none" || style.visibility === "hidden" || rect.width <= 0 || rect.height <= 0
    };
  }));
}
async function settleForCapture(page) {
  const startedAt = Date.now();
  let network_idle = true;
  await page.waitForLoadState("networkidle", { timeout: SETTLE_TIMEOUT_MS }).catch(() => {
    network_idle = false;
  });
  const sdk = network_idle ? await pollSdkIdle(page, SETTLE_TIMEOUT_MS) : null;
  return {
    settled: network_idle && (sdk?.settled ?? true),
    settle_ms: Date.now() - startedAt,
    in_flight: sdk?.in_flight ?? null,
    network_idle
  };
}
async function navigateForCapture(page, url, onAttempt) {
  const attempt = async () => {
    onAttempt?.();
    const response = await page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: PAGE_LOAD_TIMEOUT_MS
    });
    const settle = await settleForCapture(page);
    return { status: response ? response.status() : null, settle };
  };
  try {
    const first = await attempt();
    if (isTransientNavStatus(first.status)) {
      navRetriesThisRun += 1;
      logAuditEvent("nav_retry", { reason: `transient status ${first.status}`, url });
      const retried = await attempt().catch(() => first);
      logAuditEvent("nav_retry_result", { first: first.status, retried: retried.status });
      return retried;
    }
    return first;
  } catch (err) {
    if (!isTransientNavError(err))
      throw err;
    navRetriesThisRun += 1;
    logAuditEvent("nav_retry", {
      reason: err.message?.slice(0, 160),
      url
    });
    const retried = await attempt();
    logAuditEvent("nav_retry_result", { recovered: true, status: retried.status });
    return retried;
  }
}
async function navigateAndSettle(page, url, onAttempt) {
  return (await navigateForCapture(page, url, onAttempt)).status;
}
var COLOR_SCHEME_DECLARED_CHARS = 64;
var COLOR_SCHEME_SCRIPT = `(() => {
  const computed = (getComputedStyle(document.documentElement).colorScheme || "normal").trim();
  if (computed !== "normal") return computed;
  const content = document.querySelector('meta[name="color-scheme"]')?.getAttribute("content");
  return content && content.trim() ? content.trim().split(/\\s+/).join(" ") : computed;
})()`;
var DARK_SCREENSHOT_FILENAME = "screenshot-dark.png";
async function probeColorScheme(page, outputDir, settleAgain) {
  let declared = null;
  try {
    const value = await page.evaluate(COLOR_SCHEME_SCRIPT);
    declared = typeof value === "string" ? value.slice(0, COLOR_SCHEME_DECLARED_CHARS) : null;
  } catch {}
  const record = { declared, media_dependent: null, dark_frame: false };
  if (declared !== "dark" || outputDir === null)
    return record;
  const fold = () => page.screenshot({ fullPage: false, animations: "disabled" }).catch(() => null);
  const same = (a, b) => !!a && !!b && a.equals(b);
  const light = await fold();
  await settleAgain();
  if (!same(light, await fold()))
    return record;
  let dark = null;
  try {
    await page.emulateMedia({ colorScheme: "dark" });
    await settleAgain();
    dark = await fold();
  } catch {} finally {
    await page.emulateMedia({ colorScheme: null }).catch(() => {});
    await settleAgain();
  }
  if (!dark)
    return record;
  if (same(light, dark)) {
    record.media_dependent = false;
    return record;
  }
  if (!same(light, await fold()))
    return record;
  record.media_dependent = true;
  record.dark_frame = await writeFile(join3(outputDir, DARK_SCREENSHOT_FILENAME), dark).then(() => true, () => false);
  return record;
}
var MOBILE_OVERFLOW_PROBE_TIMEOUT_MS = 5000;
async function withOverflowProbeTimeout(work) {
  let timer;
  try {
    return await Promise.race([
      work,
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("mobile overflow probe timed out")), MOBILE_OVERFLOW_PROBE_TIMEOUT_MS);
      })
    ]);
  } finally {
    if (timer !== undefined)
      clearTimeout(timer);
  }
}
async function evaluateMobileOverflow(page) {
  try {
    const raw = await withOverflowProbeTimeout(page.evaluate(() => {
      const doc = document.documentElement;
      const body = document.body;
      const scrollingEl = document.scrollingElement ?? doc;
      const viewportWidth = (doc ? doc.clientWidth : 0) || window.innerWidth || 0;
      const root = document.querySelector("[data-generated-space-root]");
      const scrollWidth = Math.max(scrollingEl ? scrollingEl.scrollWidth : 0, doc ? doc.scrollWidth : 0, body ? body.scrollWidth : 0, root ? viewportWidth + root.scrollWidth - root.clientWidth : 0);
      let widestSelector = null;
      let widestRight = viewportWidth;
      const nodes = body ? body.querySelectorAll("*") : [];
      const MAX_SCAN = 4000;
      let scanned = 0;
      for (const el of Array.from(nodes)) {
        if (scanned >= MAX_SCAN)
          break;
        scanned += 1;
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0)
          continue;
        if (rect.right > widestRight + 1 && rect.right <= scrollWidth + 1) {
          widestRight = rect.right;
          const tag = el.tagName.toLowerCase();
          const id = el.id ? `#${el.id}` : "";
          const className = typeof el.className === "string" ? el.className.trim() : "";
          const cls = className.length > 0 ? "." + className.split(/\s+/).slice(0, 2).join(".") : "";
          widestSelector = `${tag}${id}${cls}`.slice(0, 120);
        }
      }
      return { viewportWidth, scrollWidth, widestSelector, scanned };
    }));
    mobileOverflowProbeFailed = false;
    return classifyMobileOverflow(raw.viewportWidth, raw.scrollWidth, raw.widestSelector);
  } catch {
    mobileOverflowProbeFailed = true;
    return classifyMobileOverflow(MOBILE_VIEWPORT.width, MOBILE_VIEWPORT.width, null);
  }
}
async function evaluateHorizontalScrollers(page) {
  try {
    const raw = await withOverflowProbeTimeout(page.evaluate(() => {
      const out = [];
      const body = document.body;
      if (!body)
        return out;
      const segment = (el) => {
        const tag = el.tagName.toLowerCase();
        const id = el.id ? `#${el.id}` : "";
        const className = typeof el.className === "string" ? el.className.trim() : "";
        const cls = className.length > 0 ? "." + className.split(/\s+/).slice(0, 2).join(".") : "";
        return `${tag}${id}${cls}`;
      };
      const shortPath = (el) => {
        const parts = [segment(el)];
        let cursor = el.parentElement;
        while (cursor !== null && cursor !== body && parts.length < 3 && !parts.some((part) => part.includes("#"))) {
          parts.unshift(segment(cursor));
          cursor = cursor.parentElement;
        }
        return parts.join(" > ").slice(0, 160);
      };
      const MAX_SCAN = 4000;
      let scanned = 0;
      for (const el of Array.from(body.querySelectorAll("*"))) {
        if (scanned >= MAX_SCAN)
          break;
        scanned += 1;
        const style = window.getComputedStyle(el);
        const overflowX = style.overflowX;
        if (overflowX !== "auto" && overflowX !== "scroll")
          continue;
        const scrollWidth = el.scrollWidth;
        const clientWidth = el.clientWidth;
        if (scrollWidth <= clientWidth)
          continue;
        const rect = el.getBoundingClientRect();
        out.push({
          selector: shortPath(el),
          scroll_width: scrollWidth,
          client_width: clientWidth,
          visible: style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0
        });
        if (out.length >= 50)
          break;
      }
      return out;
    }));
    return classifyHorizontalScrollers(raw);
  } catch {
    return [];
  }
}

class AuditNavigationError extends Error {
  status;
  error_kind;
  constructor(status, error_kind) {
    super(error_kind === "capture_transport" ? "Artifact capture local transport failed" : `Artifact render failed with HTTP status ${status ?? "missing"}`);
    this.status = status;
    this.error_kind = error_kind;
  }
}
async function captureViewport(pw, url, canonicalSlug, routeSlug, viewport, outputDir, fileName, consoleErrors, consoleWarnings, blockedRequests, externalRequests, brokenAssets, externalFetchFailures, isMobile, executablePath, notaryToken, auditSessionId, proxyServer, proxyAuthToken, proxyAuthUsername, egressLockdown, sharedBrowser = null, sandboxApiSocket = null, observeQualityProbes = false, mobileScale = 3) {
  let browser;
  let ownsBrowser = false;
  let launch_ms = 0;
  let captureTransportFailed = false;
  if (sharedBrowser) {
    browser = sharedBrowser;
  } else {
    const launchStartedAt = performance.now();
    browser = await pw.chromium.launch(buildLaunchOptions(executablePath, proxyServer, proxyAuthToken, proxyAuthUsername));
    launch_ms = performance.now() - launchStartedAt;
    ownsBrowser = true;
  }
  try {
    const context = await browser.newContext({
      viewport,
      deviceScaleFactor: isMobile ? mobileScale : 1,
      hasTouch: isMobile,
      isMobile,
      serviceWorkers: "block",
      ignoreHTTPSErrors: true
    });
    if (SCENARIO_CLOCK_OFFSET_MS !== null) {
      await context.addInitScript(shiftTimeScript(SCENARIO_CLOCK_OFFSET_MS));
    }
    const page = await context.newPage();
    const phoneBarCdp = isMobile ? await emulatePhoneBottomInset(context, page) : null;
    if (phoneBarCdp) {
      await context.addInitScript(PHONE_BAR_HOST_SCRIPT);
      await page.setViewportSize({ width: viewport.width, height: PHONE_BAR_VIEW_HEIGHT });
    }
    let phoneBarMode = isMobile ? phoneBarCdp ? "app_shell" : "unsupported" : null;
    const daemonOrigin = new URL(url).origin;
    const failedImageResponses = [];
    let probeWindowActive = false;
    const isProbeWindowActive = () => probeWindowActive;
    installPageDiagnostics(page, consoleErrors, failedImageResponses, daemonOrigin, consoleWarnings, brokenAssets, externalFetchFailures, egressLockdown, isProbeWindowActive);
    await attachAuditNetworkPolicy(page, url, canonicalSlug, routeSlug, notaryToken, auditSessionId, blockedRequests, externalRequests, sandboxApiSocket, () => {
      if (!probeWindowActive) {
        captureTransportFailed = true;
      }
    }, isProbeWindowActive);
    let priorAttemptTransportFailed = false;
    const navigation = await navigateForCapture(page, url, () => {
      priorAttemptTransportFailed ||= captureTransportFailed;
      captureTransportFailed = false;
    }).catch((error) => {
      if (priorAttemptTransportFailed || captureTransportFailed) {
        throw new AuditNavigationError(null, "capture_transport");
      }
      throw error;
    });
    const navStatus = navigation.status;
    if (navStatus === null || navStatus < 200 || navStatus >= 300) {
      throw new AuditNavigationError(navStatus);
    }
    let settle = navigation.settle;
    const settleAgain = async () => {
      const again = await settleForCapture(page);
      settle = { ...again, settle_ms: settle.settle_ms + again.settle_ms };
    };
    const retried = !settle.settled;
    if (retried)
      await settleAgain();
    if (phoneBarCdp) {
      phoneBarMode = await withProbeTimeout(phoneBarPageMode(page), "phone bar mode", PHONE_BAR_STEP_TIMEOUT_MS).catch(() => "mode_probe_failed");
      if (phoneBarMode !== "app_shell") {
        let left = false;
        await withProbeTimeout((async () => {
          await leavePhoneBarView(phoneBarCdp, page, viewport.height);
          left = true;
          await settleAgain();
        })(), "phone bar exit", SETTLE_TIMEOUT_MS + PHONE_BAR_STEP_TIMEOUT_MS).catch(() => {
          if (!left)
            phoneBarMode = "leave_failed";
        });
      }
    }
    const color_scheme = await probeColorScheme(page, isMobile ? null : outputDir, settleAgain);
    const readiness = { ...settle, retried };
    const text_issues = scanTextIssues(await readBodyText(page));
    const rawImages = await collectRawImages(page);
    const images = summarizeImages(rawImages, failedImageResponses, daemonOrigin, egressLockdown);
    const mobile_layout = isMobile ? await evaluateMobileOverflow(page) : null;
    const horizontal_scrollers = isMobile ? await evaluateHorizontalScrollers(page) : [];
    let interactive_nodes = 0;
    let clipped = [];
    let barDrawn = false;
    if (phoneBarMode === "app_shell") {
      barDrawn = await drawPhoneBar(page).then(() => true, () => false);
      if (!barDrawn)
        phoneBarMode = "draw_failed";
    }
    let unreachable_controls = await observeNodes(page).then((walk) => {
      interactive_nodes = walk.interactive_nodes;
      clipped = clippedNodes(walk);
      return walk.unreachable;
    }).catch(() => []);
    if (unreachable_controls.length > 0) {
      try {
        await page.waitForTimeout(TRANSITION_DOUBLE_TAKE_MS);
        const second = await observeNodes(page);
        unreachable_controls = confirmTransientUnreachable(unreachable_controls, second.unreachable);
        clipped = clippedNodes(second);
      } catch {}
    }
    const screenshotPath = join3(outputDir, fileName);
    if (barDrawn) {
      await withProbeTimeout(removePhoneBar(page), "phone bar removal", PHONE_BAR_STEP_TIMEOUT_MS).catch(() => {});
    }
    await page.screenshot({ path: screenshotPath, fullPage: false });
    let fullpage_screenshot_path = null;
    let aria_snapshot = null;
    let document_text = null;
    let blocked_affordances = [];
    if (!isMobile) {
      const fullPagePath = join3(outputDir, FULLPAGE_SCREENSHOT_FILENAME);
      try {
        await page.screenshot({ path: fullPagePath, fullPage: true });
        fullpage_screenshot_path = fullPagePath;
      } catch {}
      aria_snapshot = capAriaSnapshot(await ariaSnapshot(page));
      try {
        const extracted = await extractDocumentText(page);
        const textPath = join3(outputDir, DOCUMENT_TEXT_FILENAME);
        await writeFile(textPath, extracted.text, "utf8");
        document_text = {
          path: textPath,
          chars: extracted.text.length,
          truncated: extracted.truncated,
          visible_words: extracted.visibleWords
        };
      } catch {}
      blocked_affordances = await detectBlockedAffordances(page);
    }
    let quality_telemetry = null;
    if (observeQualityProbes && !captureTransportFailed) {
      probeWindowActive = true;
      quality_telemetry = await runViewportQualityProbes(page, isMobile);
    }
    if (captureTransportFailed) {
      throw new AuditNavigationError(null, "capture_transport");
    }
    const viewHeight = phoneBarMode === "app_shell" || phoneBarMode === "draw_failed" ? PHONE_BAR_VIEW_HEIGHT : phoneBarMode === "leave_failed" ? page.viewportSize()?.height ?? viewport.height : viewport.height;
    let tap_diagnostics = {};
    if (isMobile && unreachable_controls.length > 0) {
      probeWindowActive = true;
      const last = await page.setViewportSize({ width: viewport.width, height: viewHeight }).then(() => observeNodes(page, true)).catch(() => null);
      tap_diagnostics = { tap_cleared: 0, tap_undrawn: 0, tap_walk_failed: last === null };
      if (last !== null) {
        const undrawn = await undrawnTapPlaces(page, last);
        const kept = new Set([...last.unreachable, ...undrawn].map(unreachableKey));
        const cleared = new Set((last.tap_operated ?? []).map(unreachableKey).filter((k) => !kept.has(k)));
        const reported = unreachable_controls.length;
        unreachable_controls = unreachable_controls.filter((u) => u.phone_bar !== undefined || !cleared.has(unreachableKey(u)));
        tap_diagnostics.tap_cleared = reported - unreachable_controls.length;
        tap_diagnostics.tap_undrawn = undrawn.length;
      }
    }
    await context.close();
    if (isMobile)
      phoneBarModeThisRun = phoneBarMode;
    return {
      screenshot_path: screenshotPath,
      view_height: viewHeight,
      images,
      text_issues,
      nav_status: navStatus,
      mobile_layout,
      horizontal_scrollers,
      unreachable_controls,
      clipped,
      interactive_nodes,
      fullpage_screenshot_path,
      aria_snapshot,
      document_text,
      blocked_affordances,
      readiness,
      color_scheme,
      launch_ms,
      quality_telemetry,
      tap_diagnostics
    };
  } catch (error) {
    if (captureTransportFailed) {
      throw new AuditNavigationError(null, "capture_transport");
    }
    throw error;
  } finally {
    if (ownsBrowser) {
      await browser.close();
    }
  }
}
async function captureTargetView(pw, args, spec, outputDir, sharedBrowser, executablePath, sinks) {
  const result = {
    name: spec.name,
    color_scheme: spec.colorScheme,
    ...spec.viewport,
    screenshot_path: null,
    scroll_x_px: 0,
    scroll_y_px: 0,
    outside: [],
    focused: null,
    low_contrast: [],
    opaque_background: null,
    control_count: 0,
    controls: [],
    small_text: [],
    clipped: [],
    error: null
  };
  let browser = sharedBrowser;
  let ownsBrowser = false;
  try {
    if (browser === null) {
      browser = await pw.chromium.launch(buildLaunchOptions(executablePath, args.proxyServer, args.proxyAuthToken, args.proxyAuthUsername));
      ownsBrowser = true;
    }
    const context = await browser.newContext({
      viewport: spec.viewport,
      deviceScaleFactor: spec.name === "display_glasses" ? 1 : 2,
      colorScheme: spec.colorScheme,
      serviceWorkers: "block",
      ignoreHTTPSErrors: true
    });
    try {
      if (SCENARIO_CLOCK_OFFSET_MS !== null) {
        await context.addInitScript(shiftTimeScript(SCENARIO_CLOCK_OFFSET_MS));
      }
      const page = await context.newPage();
      const daemonOrigin = new URL(args.url).origin;
      installPageDiagnostics(page, sinks.consoleErrors, [], daemonOrigin, sinks.consoleWarnings, sinks.brokenAssets, sinks.externalFetchFailures, args.egressLockdown);
      await attachAuditNetworkPolicy(page, args.url, args.slug, args.routeSlug, args.notaryToken, args.auditSessionId, sinks.blockedRequests, sinks.externalRequests, args.sandboxApiSocket ?? null);
      const navigation = await navigateForCapture(page, `${args.url}#${spec.hash}`, () => {});
      if (navigation.status === null || navigation.status < 200 || navigation.status >= 300) {
        throw new Error(`navigation returned HTTP ${navigation.status ?? "no response"}`);
      }
      if (!navigation.settle.settled)
        await settleForCapture(page);
      if (spec.backdrop !== null)
        await page.evaluate(paintHostBackdrop, spec.backdrop);
      const measure = await page.evaluate(measureTargetView, {
        displayGlasses: spec.name === "display_glasses",
        inset: spec.inset,
        cornerRadius: spec.cornerRadius,
        checkFocus: spec.checkFocus,
        limit: OUTSIDE_LIMIT,
        backdrop: spec.backdrop,
        minFontPx: WIDGET_MIN_FONT_PX
      });
      Object.assign(result, measure);
      result.clipped = await observeNodes(page).then((walk) => clippedNodes(walk)).catch(() => []);
      const screenshotPath = join3(outputDir, spec.fileName);
      await page.screenshot({ path: screenshotPath, fullPage: false });
      result.screenshot_path = screenshotPath;
    } finally {
      await context.close().catch(() => {});
    }
  } catch (err) {
    result.error = err.message.slice(0, 300);
    sinks.consoleErrors.push(`${targetViewLabel(spec)} capture failed: ${result.error}`);
  } finally {
    if (ownsBrowser && browser !== null)
      await browser.close().catch(() => {});
  }
  return result;
}
async function runAudit(args) {
  const started = performance.now();
  navRetriesThisRun = 0;
  mobileOverflowProbeFailed = false;
  phoneBarModeThisRun = null;
  const report = emptyReport(args);
  const consoleErrors = [];
  const consoleWarnings = [];
  const blockedRequests = [];
  const externalRequests = newExternalRequestLog();
  const brokenAssets = [];
  const externalFetchFailures = { count: 0, samples: [] };
  const outputDir = args.outputDir;
  let sharedLaunchFailed = false;
  let concurrentDesktopRetried = false;
  let targetViewLaunches = 0;
  let concurrentMobileRetried = false;
  logAuditEvent("start", {
    slug: args.slug,
    capture: args.captureMode
  });
  await mkdir(outputDir, { recursive: true });
  let executablePath;
  try {
    executablePath = findSystemChrome();
    if (executablePath === null && !args.skipInstall) {
      await ensureChromium();
    }
  } catch (err) {
    report.ok = false;
    report.error = `chromium unavailable: ${err.message}`;
    report.duration_ms = performance.now() - started;
    report.console_errors = consoleErrors;
    return report;
  }
  let pw;
  try {
    pw = await loadPlaywright();
  } catch (err) {
    report.ok = false;
    report.error = `playwright module not loadable: ${err.message}`;
    report.duration_ms = performance.now() - started;
    report.console_errors = consoleErrors;
    return report;
  }
  let sharedBrowser = null;
  let sharedLaunchMs = 0;
  try {
    const sharedLaunchStartedAt = performance.now();
    sharedBrowser = await pw.chromium.launch(buildLaunchOptions(executablePath, args.proxyServer, args.proxyAuthToken, args.proxyAuthUsername));
    sharedLaunchMs = performance.now() - sharedLaunchStartedAt;
    logAuditEvent("shared_browser_launched", { launch_ms: sharedLaunchMs });
  } catch (err) {
    sharedLaunchFailed = true;
    consoleErrors.push(`shared browser launch failed; using per-pass launches: ${err.message}`);
    logAuditEvent("shared_browser_launch_failed", {
      error: err.message?.slice(0, 160)
    });
    sharedBrowser = null;
  }
  const liveShared = () => sharedBrowser !== null && sharedBrowser.isConnected() ? sharedBrowser : null;
  let concurrentViewportsRan = false;
  let tapDiagnostics = {};
  try {
    let desktopQuality = null;
    let mobileQuality = null;
    const runDesktop = async () => {
      desktopQuality = null;
      const desktopStartedAt = performance.now();
      try {
        const desktop = await captureViewport(pw, args.url, args.slug, args.routeSlug, DESKTOP_VIEWPORT, outputDir, SCREENSHOT_FILENAME, consoleErrors, consoleWarnings, blockedRequests, externalRequests, brokenAssets, externalFetchFailures, false, executablePath, args.notaryToken, args.auditSessionId, args.proxyServer, args.proxyAuthToken, args.proxyAuthUsername, args.egressLockdown, liveShared(), args.sandboxApiSocket ?? null, args.observeQualityProbes);
        desktopQuality = desktop.quality_telemetry;
        report.viewports.desktop.screenshot_path = desktop.screenshot_path;
        report.viewports.desktop.fullpage_screenshot_path = desktop.fullpage_screenshot_path;
        report.unreachable_controls.desktop = desktop.unreachable_controls;
        report.clipped.desktop = desktop.clipped;
        report.aria_snapshot = desktop.aria_snapshot;
        report.document_text = desktop.document_text;
        report.blocked_affordances = desktop.blocked_affordances;
        report.interactive_nodes = Math.max(report.interactive_nodes, desktop.interactive_nodes);
        report.nav_status = desktop.nav_status;
        report.images = desktop.images;
        report.text_issues = desktop.text_issues;
        report.readiness.desktop = desktop.readiness;
        report.color_scheme = desktop.color_scheme;
        report.cold_launch_ms = sharedBrowser !== null ? sharedLaunchMs : desktop.launch_ms;
        return true;
      } catch (err) {
        report.ok = false;
        report.error = `desktop capture failed: ${err.message}`;
        if (err instanceof AuditNavigationError) {
          report.nav_status = err.status;
          report.error_kind = err.error_kind;
        }
        return false;
      } finally {
        report.desktop_ms = performance.now() - desktopStartedAt;
      }
    };
    const runMobile = async () => {
      if (args.captureMode === CAPTURE_MODE_DESKTOP_ONLY)
        return true;
      mobileQuality = null;
      const mobileStartedAt = performance.now();
      try {
        const mobile = await captureViewport(pw, args.url, args.slug, args.routeSlug, MOBILE_VIEWPORT, outputDir, MOBILE_SCREENSHOT_FILENAME, consoleErrors, consoleWarnings, blockedRequests, externalRequests, brokenAssets, externalFetchFailures, true, executablePath, args.notaryToken, args.auditSessionId, args.proxyServer, args.proxyAuthToken, args.proxyAuthUsername, args.egressLockdown, liveShared(), args.sandboxApiSocket ?? null, args.observeQualityProbes, args.mobileScale);
        mobileQuality = mobile.quality_telemetry;
        tapDiagnostics = mobile.tap_diagnostics;
        report.viewports.mobile.screenshot_path = mobile.screenshot_path;
        report.viewports.mobile.height = mobile.view_height;
        report.mobile_layout = mobile.mobile_layout;
        report.horizontal_scrollers = mobile.horizontal_scrollers;
        report.unreachable_controls.mobile = mobile.unreachable_controls;
        report.clipped.mobile = mobile.clipped;
        report.interactive_nodes = Math.max(report.interactive_nodes, mobile.interactive_nodes);
        report.readiness.mobile = mobile.readiness;
        report.color_scheme ??= mobile.color_scheme;
        return true;
      } catch (err) {
        consoleErrors.push(`mobile capture failed: ${err.message}`);
        return false;
      } finally {
        report.mobile_ms = performance.now() - mobileStartedAt;
      }
    };
    const runConcurrentViewports = sharedBrowser !== null && args.captureMode !== CAPTURE_MODE_DESKTOP_ONLY;
    if (runConcurrentViewports) {
      const [desktopOk, mobileOk] = await Promise.all([runDesktop(), runMobile()]);
      concurrentViewportsRan = true;
      if (!desktopOk) {
        concurrentDesktopRetried = true;
        logAuditEvent("concurrent_desktop_retry", {
          reason: "desktop failed under concurrency; retrying serially"
        });
        report.ok = true;
        report.error = undefined;
        report.error_kind = undefined;
        await runDesktop();
      }
      if (!mobileOk) {
        concurrentMobileRetried = true;
        logAuditEvent("concurrent_mobile_retry", {
          reason: "mobile failed under concurrency; retrying serially"
        });
        await runMobile();
      }
    } else {
      await runDesktop();
      await runMobile();
    }
    if (report.ok && args.observeQualityProbes) {
      report.quality_probes_telemetry = assembleQualityProbesTelemetry(desktopQuality, mobileQuality, args.captureMode !== CAPTURE_MODE_DESKTOP_ONLY, concurrentViewportsRan && !concurrentDesktopRetried && !concurrentMobileRetried);
    }
    if (report.ok && args.targetViews.length > 0) {
      const targetsStartedAt = performance.now();
      report.targets = [];
      for (const spec of args.targetViews) {
        if (liveShared() === null)
          targetViewLaunches += 1;
        report.targets.push(await captureTargetView(pw, args, spec, outputDir, liveShared(), executablePath, {
          consoleErrors,
          consoleWarnings,
          blockedRequests,
          externalRequests,
          brokenAssets,
          externalFetchFailures
        }));
      }
      logAuditEvent("target_views", {
        views: args.targetViews.map(targetViewLabel).join(","),
        ms: Math.round(performance.now() - targetsStartedAt)
      });
    }
  } finally {
    if (sharedBrowser !== null) {
      await sharedBrowser.close().catch(() => {});
    }
  }
  report.browser_launches = (sharedBrowser !== null ? 1 : 1 + (args.captureMode !== CAPTURE_MODE_DESKTOP_ONLY ? 1 : 0)) + targetViewLaunches;
  report.audit_path = concurrentViewportsRan ? "shared-concurrent" : sharedBrowser !== null ? "shared" : "current";
  report.console_errors = consoleErrors;
  report.console_warnings = consoleWarnings;
  report.external_fetch_failures = externalFetchFailures.count;
  report.external_fetch_failure_samples = externalFetchFailures.samples;
  report.blocked_requests = blockedRequests;
  report.external_requests = externalRequests.requests;
  report.external_requests_dropped = externalRequests.dropped;
  report.external_requests_dropped_data_bearing = externalRequests.dropped_data_bearing;
  const ledger = args.transport;
  report.transport_ledger_active = ledger !== null;
  report.egress_lockdown = args.egressLockdown;
  if (ledger !== null) {
    report.transport_connections = [...ledger.state.entries.values()];
    report.transport_udp_attempts = ledger.state.udp_attempts;
    report.transport_overflow = ledger.state.overflow;
    const explained = new Set;
    const auditDestination = ledgerDestinationKey(args.url);
    if (auditDestination !== null) {
      explained.add(auditDestination);
    }
    for (const request of externalRequests.requests) {
      const destination = ledgerDestinationKey(request.url);
      if (destination !== null) {
        explained.add(destination);
      }
    }
    report.unexplained_transport_hosts = unexplainedTransportHosts(ledger.state, explained);
  }
  report.broken_assets = dedupeBrokenAssets(brokenAssets);
  report.duration_ms = performance.now() - started;
  report.diagnostics = {
    audit_path: report.audit_path ?? "current",
    concurrent_ran: concurrentViewportsRan,
    concurrent_desktop_retry: concurrentDesktopRetried,
    concurrent_mobile_retry: concurrentMobileRetried,
    shared_launch_failed: sharedLaunchFailed,
    nav_retries: navRetriesThisRun,
    settle_retries: (report.readiness.desktop?.retried ? 1 : 0) + (report.readiness.mobile?.retried ? 1 : 0),
    mobile_overflow_px: mobileOverflowProbeFailed ? undefined : report.mobile_layout?.overflow_px,
    mobile_overflow_probe_failed: mobileOverflowProbeFailed || undefined,
    ...tapDiagnostics,
    phone_bar: phoneBarModeThisRun ?? undefined
  };
  logAuditEvent("done", {
    ok: report.ok,
    duration_ms: report.duration_ms,
    audit_path: report.audit_path,
    browser_launches: report.browser_launches,
    cold_launch_ms: report.cold_launch_ms,
    desktop_ms: report.desktop_ms,
    mobile_ms: report.mobile_ms,
    interactive_nodes: report.interactive_nodes,
    diagnostics: report.diagnostics
  });
  return report;
}
var BLUEPRINT_DEADLINE_MS = 140000;
async function runBlueprintCapture(args) {
  const started = performance.now();
  const report = { ok: true, duration_ms: 0, routes: [], missed: [] };
  let browser = null;
  try {
    const replacements = await readReplacements(args.outputDir);
    const executablePath = findSystemChrome();
    if (executablePath === null && !args.skipInstall)
      await ensureChromium();
    const pw = await loadPlaywright();
    browser = await pw.chromium.launch(buildLaunchOptions(executablePath, args.proxyServer, args.proxyAuthToken, args.proxyAuthUsername));
    const pinnedNow = Date.now() + (SCENARIO_CLOCK_OFFSET_MS ?? 0);
    const capture = {
      replacements,
      pinnedNow,
      deadline: started + BLUEPRINT_DEADLINE_MS,
      routes: new Map,
      missed: report.missed
    };
    for (const viewport of [DESKTOP_VIEWPORT, MOBILE_VIEWPORT]) {
      if (performance.now() >= capture.deadline)
        break;
      await captureBlueprintViewport(browser, args, viewport, capture);
    }
    report.routes = [...capture.routes.values()];
  } catch (err) {
    report.ok = false;
    report.error = `blueprint capture failed: ${err.message}`;
  } finally {
    await browser?.close().catch(() => {});
    report.duration_ms = performance.now() - started;
  }
  return report;
}
async function captureBlueprintViewport(browser, args, viewport, { replacements, pinnedNow, deadline, routes, missed }) {
  const mobile = viewport.width === MOBILE_VIEWPORT.width;
  const opened = await openBlueprintPage(browser, args, viewport, pinnedNow);
  try {
    const { page } = opened;
    const label = `${viewport.width}x${viewport.height}`;
    await openFirstScreen(page, args.url);
    const targets = await navTargets(page, replacements);
    const home = blueprintRoute(routes, { key: "", name: "home" });
    await shootBlueprintRoute(page, args.outputDir, home, label, replacements);
    for (const target of mobile ? targets.filter(({ key }) => routes.has(key)) : targets) {
      if (performance.now() >= deadline)
        break;
      if (!await openFromFirstScreen(page, args.url, target, replacements)) {
        missed.push({ viewport: label, name: target.name });
        continue;
      }
      const route = blueprintRoute(routes, target);
      await shootBlueprintRoute(page, args.outputDir, route, label, replacements);
    }
    if (opened.transportFailed()) {
      throw new AuditNavigationError(null, "capture_transport");
    }
  } finally {
    await opened.page.context().close().catch(() => {});
  }
}
async function openBlueprintPage(browser, args, viewport, pinnedNow) {
  const context = await browser.newContext(blueprintContextOptions(viewport));
  await context.clock.setFixedTime(pinnedNow);
  await context.addInitScript(() => {
    const attachShadow = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function(init) {
      return attachShadow.call(this, { ...init, mode: "open" });
    };
  });
  const page = await context.newPage();
  let failed = false;
  await attachAuditNetworkPolicy(page, args.url, args.slug, args.routeSlug, args.notaryToken, args.auditSessionId, [], newExternalRequestLog(), args.sandboxApiSocket ?? null, () => failed = true);
  return { page, transportFailed: () => failed };
}
async function openFirstScreen(page, url) {
  const navigation = await navigateForCapture(page, url);
  if (navigation.status === null || navigation.status < 200 || navigation.status >= 300) {
    throw new AuditNavigationError(navigation.status);
  }
  if (!navigation.settle.settled)
    await settleForCapture(page);
}
async function openFromFirstScreen(page, url, target, replacements) {
  await openFirstScreen(page, url);
  const found = (await navTargets(page, replacements)).find(({ key }) => key === target.key);
  if (found === undefined || !await openNavTarget(page, found.index))
    return false;
  if (!(await settleForCapture(page)).settled)
    await settleForCapture(page);
  return true;
}
function blueprintContextOptions(viewport) {
  const mobile = viewport.width === MOBILE_VIEWPORT.width;
  return {
    viewport,
    deviceScaleFactor: 1,
    isMobile: mobile,
    hasTouch: mobile,
    serviceWorkers: "block",
    ignoreHTTPSErrors: true,
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "light",
    reducedMotion: "reduce"
  };
}
function blueprintRoute(routes, { key, name }) {
  const known = routes.get(key);
  if (known !== undefined)
    return known;
  const taken = new Set([...routes.values()].map((route) => route.slug));
  taken.add("home");
  const route = {
    control: controlDigest(key),
    slug: key === "" ? "home" : routeSlug(name, taken),
    shots: [],
    matched: [],
    unreplaced: []
  };
  routes.set(key, route);
  return route;
}
async function shootBlueprintRoute(page, outputDir, route, label, replacements) {
  const { matched, unreplaced } = await replacePageText(page, replacements);
  route.matched = [...new Set([...route.matched, ...matched])];
  route.unreplaced = [...new Set([...route.unreplaced, ...unreplaced])];
  const file = `${route.slug}-${label}.png`;
  const png = await page.screenshot({ path: join3(outputDir, file), fullPage: false });
  route.unreplaced = [...new Set([...route.unreplaced, ...await unreplacedOn(page, replacements)])];
  route.shots.push({ viewport: label, file, sha256: createHash2("sha256").update(png).digest("hex") });
}
var LEDGER_START_FAILURE_MARKER = "hatch-transport-ledger-start-failure";
var LEDGER_START_FAILURE_MESSAGE = "transport ledger failed to start; audit aborted (retryable)";
async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}
`);
    return 1;
  }
  const tokens = await readAuditTokensFromStdin();
  args = {
    ...args,
    notaryToken: tokens.notaryToken,
    proxyAuthToken: tokens.proxyAuthToken
  };
  const proxyAuthHeader = args.proxyServer !== null && args.proxyAuthToken !== null ? "Basic " + Buffer.from(`${args.proxyAuthUsername ?? "hatch-runtime"}:${args.proxyAuthToken}`).toString("base64") : null;
  args = { ...args, egressLockdown: args.egressLockdown || proxyAuthHeader !== null };
  let transportLedger = null;
  let ledgerStartFailure = null;
  if (args.proxyServer !== null) {
    try {
      const auditDestination = ledgerDestinationKey(args.url);
      if (auditDestination === null) {
        throw new Error(`audit url has no TCP destination: ${args.url}`);
      }
      transportLedger = await startTransportLedger(args.proxyServer, {
        upstreamProxyAuthHeader: proxyAuthHeader,
        unixSocket: chromiumSandboxed(),
        ...args.egressLockdown ? { allowedDestinations: new Set([auditDestination]) } : {}
      });
      args = {
        ...args,
        proxyServer: transportLedger.server,
        proxyAuthToken: null,
        transport: transportLedger
      };
    } catch {
      transportLedger = null;
      if (args.egressLockdown) {
        process.stderr.write(`playwright-audit: ${LEDGER_START_FAILURE_MARKER}: ${LEDGER_START_FAILURE_MESSAGE}
`);
        ledgerStartFailure = LEDGER_START_FAILURE_MESSAGE;
      } else {
        process.stderr.write(`playwright-audit: transport ledger failed to start; continuing unobserved and unattributed (no lockdown requested)
`);
        args = {
          ...args,
          proxyAuthToken: null,
          proxyServer: chromiumSandboxed() ? null : args.proxyServer
        };
      }
    }
  }
  const startFailure = ledgerStartFailure;
  let report;
  try {
    if (startFailure !== null) {
      throw new Error(startFailure);
    }
    report = args.captureMode === CAPTURE_MODE_BLUEPRINT ? await runBlueprintCapture(args) : await runAudit(args);
  } catch (err) {
    report = {
      ok: false,
      url: args.url,
      duration_ms: 0,
      output_dir: args.outputDir,
      nav_status: null,
      viewports: {
        desktop: { ...DESKTOP_VIEWPORT, screenshot_path: null, fullpage_screenshot_path: null },
        mobile: { ...MOBILE_VIEWPORT, screenshot_path: null }
      },
      mobile_layout: null,
      horizontal_scrollers: [],
      unreachable_controls: { desktop: [], mobile: [] },
      images: {
        total: 0,
        broken: [],
        duplicate: [],
        unstable: [],
        failed_requests: [],
        external_blocked: { count: 0, sample: [] },
        sample_urls: [],
        verdict: "pass"
      },
      text_issues: [],
      clipped: { desktop: [], mobile: [] },
      console_errors: [],
      console_warnings: [],
      external_fetch_failures: 0,
      external_fetch_failure_samples: [],
      blocked_requests: [],
      external_requests: [],
      external_requests_dropped: 0,
      external_requests_dropped_data_bearing: 0,
      transport_ledger_active: false,
      egress_lockdown: args.egressLockdown,
      transport_connections: [],
      transport_udp_attempts: 0,
      transport_overflow: 0,
      unexplained_transport_hosts: [],
      broken_assets: [],
      blocked_affordances: [],
      aria_snapshot: null,
      document_text: null,
      interactive_nodes: 0,
      audit_session_id: args.auditSessionId,
      readiness: { desktop: null, mobile: null },
      color_scheme: null,
      error: startFailure !== null ? startFailure : `unexpected: ${err.message}`
    };
  } finally {
    if (transportLedger !== null) {
      try {
        await transportLedger.close();
      } catch {}
    }
  }
  const reportPath = join3(args.outputDir, "report.json");
  await mkdir(args.outputDir, { recursive: true });
  const reportBytes = JSON.stringify(report, null, 2) + `
`;
  await writeFile(reportPath, reportBytes);
  process.stdout.write(`report-sha256:${createHash2("sha256").update(reportBytes).digest("hex")}
`);
  process.stdout.write(reportPath + `
`);
  return 0;
}
if (import.meta.main) {
  main().then((code) => process.exit(code), (err) => {
    process.stderr.write(`playwright-audit fatal: ${String(err)}
`);
    process.exit(1);
  });
}
export {
  CHROME_HARDENING_ARGS,
  CHROME_PHONE_HOME_BYPASS_HOSTS,
  DESKTOP_VIEWPORT,
  MOBILE_VIEWPORT,
  assembleQualityProbesTelemetry,
  attachAuditNetworkPolicy,
  buildLaunchOptions,
  capAriaSnapshot,
  chromiumSandboxed,
  classifyHorizontalScrollers,
  classifyImageSource,
  classifyMobileOverflow,
  collectRawImages,
  confirmTransientUnreachable,
  dedupeAndSample,
  dedupeBrokenAssets,
  ensureChromium,
  findSystemChrome,
  formatConsoleError,
  formatConsoleWarning,
  installPageDiagnostics,
  isAuditRequestAllowed,
  isDaemonRootFaviconRequest,
  isDataBearingRequest,
  isExternalFetchFailure,
  isHighPriorityWarning,
  isTransientNavError,
  isTransientNavStatus,
  loadPlaywright,
  navigateAndSettle,
  navigateForCapture,
  newExternalRequestLog,
  parseArgs,
  parseCaptureMode,
  parseMobileScale,
  readAuditTokensFromStdin,
  readBodyText,
  recordExternalRequest,
  runViewportQualityProbes,
  safeOrigin,
  scanTextIssues,
  settleForCapture,
  summarizeImages
};
