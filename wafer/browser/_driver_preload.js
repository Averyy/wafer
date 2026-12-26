// Loaded into Patchright's driver (node --require, via hardened_driver_env).
//
// Playwright auto-attaches every target from its root browser session with
// waitForDebuggerOnStart and, for a shared worker, resumes and detaches it at
// once (crBrowser.js). Chromium queues that resume until the worker exists and
// flushes it ahead of wafer's override, so a shared worker could run its first
// script with the launch's empty high-entropy client hints: 15-17 of 100 for a
// blob: worker, which no request hold can reach (measured 2026-10-06 on a real
// sensor's worker). Excluding shared workers from that one auto-attach leaves
// wafer's browser session as the only one that pauses them, so it resumes each
// only after its override is in. Playwright uses shared workers for nothing.
//
// Only the root session's filterless Target.setAutoAttach is changed, and it
// keeps Chromium's default filter otherwise (target_handler.cc: exclude
// "browser" and "tab", include the rest). If the driver's modules change shape
// this does nothing, and wafer falls back to racing the resume.
'use strict';

const Module = require('module');
const childProcess = require('child_process');

const MAC_DISABLED_FEATURE = 'MacAppCodeSignClone';
// macOS saves no windows of this Chrome, which crashed it. The value has to be
// a word of its own, and Chrome takes that for a page to open: it does not
// under --no-startup-window (docs/ref-headless.md).
const MAC_SAVE_NO_WINDOWS = ['-ApplePersistence', 'about:blank'];

// How long Chrome has to end itself once it is asked to, before it is killed
// with its children. Playwright gives it 30 s, or no limit when the driver
// itself is told to end, and the solver's next work waits for it: 10 to 30 s
// on a Mac under heavy load (docs/ref-headless.md).
const CHROME_EXIT_MS = 3000;

function endInTime(chrome) {
  const commands = chrome.stdio && chrome.stdio[3];
  if (!commands || typeof commands.write !== 'function') {
    return;
  }
  const write = commands.write;
  commands.write = function (data, ...rest) {
    if (typeof data === 'string' && data.length < 200 && data.includes('"Browser.close"')) {
      const timer = setTimeout(() => {
        try {
          // Not chrome.kill(): Playwright then takes it for ended.
          process.kill(process.platform === 'win32' ? chrome.pid : -chrome.pid, 'SIGKILL');
        } catch (e) {
          // It has gone meanwhile.
        }
      }, CHROME_EXIT_MS);
      chrome.once('close', () => clearTimeout(timer));
    }
    return write.call(this, data, ...rest);
  };
}

const spawn = childProcess.spawn;
childProcess.spawn = function (command, args, ...rest) {
  // Playwright's sign of a browser whose profile is thrown away.
  const throwaway = Array.isArray(args) && args.includes('--no-startup-window');
  if (process.platform === 'darwin' && Array.isArray(args)) {
    args = args.map((arg) =>
      typeof arg === 'string' && arg.startsWith('--disable-features=')
        ? `${arg},${MAC_DISABLED_FEATURE}`
        : arg,
    );
    if (throwaway) {
      args.push(...MAC_SAVE_NO_WINDOWS);
    }
  }
  const child = spawn.call(this, command, args, ...rest);
  if (throwaway) {
    endInTime(child);
  }
  return child;
};

const SHARED_WORKER_FILTER = [
  { type: 'shared_worker', exclude: true },
  { type: 'browser', exclude: true },
  { type: 'tab', exclude: true },
  {},
];

function patch(exports) {
  const connection = exports && exports.CRConnection;
  const proto = connection && connection.prototype;
  if (!proto || typeof proto._rawSend !== 'function' || proto.__waferSharedWorkers) {
    return;
  }
  const rawSend = proto._rawSend;
  proto._rawSend = function (sessionId, method, params) {
    if (!sessionId && method === 'Target.setAutoAttach' && params && !params.filter) {
      params = Object.assign({}, params, { filter: SHARED_WORKER_FILTER });
    }
    return rawSend.call(this, sessionId, method, params);
  };
  proto.__waferSharedWorkers = true;
}

// Popups. Playwright sets up every page it attaches, popups included, and
// resumes it at the end of that setup (crPage.js, FrameSession._initialize);
// it sends a user-agent override first only when the context has a user
// agent or locale. So a popup's first document ran with the launch's empty
// high-entropy client hints (3 of 3), and wafer's own override, applied once
// Playwright reports the popup, came too late for it. harden_page publishes
// its override for the browser's user agent in the file WAFER_UA_PARAMS
// names; on a page session (one that sent Page.enable) that set no user
// agent of its own, it is sent right before Playwright's resume, and Chrome
// handles a session's commands in order. A context with a user agent or
// locale keeps Playwright's own override.
const fs = require('fs');

function waferOverride(browserUserAgent) {
  const file = process.env.WAFER_UA_PARAMS;
  if (!file || !browserUserAgent) {
    return null;
  }
  try {
    const table = JSON.parse(fs.readFileSync(file, 'utf8'));
    return table[browserUserAgent] || null;
  } catch (e) {
    return null;
  }
}

// Input Chrome never acknowledges. An Input.dispatch* command answers once the
// renderer has handled the event, and one in flight when the frame it went to
// is torn down is never answered: DataDome's full-page iframe on mouser.com
// was removed as the cleared page committed its reload, 4-14 ms after a
// mouseMoved, and that move never returned (macOS, 2 of 16 solves, on 0.7.11
// too). Playwright waits for the answer with no deadline, so the solve sat in
// mouse.move to its own timeout and the browser was then killed (see
// docs/ref-headless.md). An answer
// that has not come within INPUT_ACK_MS is taken as given; the event is
// Chrome's either way, and it keeps queued input in order. Measured acks:
// median 11 ms, slowest 354 ms of 1,467 (2026-11-04).
const INPUT_ACK_MS = 3000;
const INPUT_METHODS = new Set([
  'Input.dispatchMouseEvent',
  'Input.dispatchKeyEvent',
  'Input.dispatchTouchEvent',
  'Input.dispatchDragEvent',
  'Input.insertText',
]);

function boundedInput(result) {
  if (!result || typeof result.then !== 'function') {
    return result;
  }
  let timer;
  const unanswered = new Promise((resolve) => {
    timer = setTimeout(() => resolve({}), INPUT_ACK_MS);
    if (timer.unref) {
      timer.unref();
    }
  });
  result.then(() => clearTimeout(timer), () => clearTimeout(timer));
  return Promise.race([result, unanswered]);
}

function patchSession(exports) {
  const session = exports && exports.CRSession;
  const proto = session && session.prototype;
  if (!proto || typeof proto.send !== 'function' || proto.__waferUserAgent) {
    return;
  }
  const send = proto.send;
  proto.send = function (method, params) {
    const connection = this._connection;
    if (method === 'Page.enable') {
      this.__waferPage = true;
    } else if (method === 'Emulation.setUserAgentOverride') {
      // Playwright's own, from a context user agent or locale.
      this.__waferOverridden = true;
    } else if (
      method === 'Runtime.runIfWaitingForDebugger' &&
      this.__waferPage && !this.__waferOverridden && connection
    ) {
      const override = waferOverride(connection.__waferBrowserUserAgent);
      if (override) {
        this.__waferOverridden = true;
        send.call(this, 'Emulation.setUserAgentOverride', override).catch(() => {});
      }
    }
    const result = send.call(this, method, params);
    if (INPUT_METHODS.has(method)) {
      return boundedInput(result);
    }
    if (method === 'Browser.getVersion' && connection && result && result.then) {
      // The browser's own user agent: what wafer keys its override by.
      result.then((version) => {
        if (version && version.userAgent && !connection.__waferBrowserUserAgent) {
          connection.__waferBrowserUserAgent = version.userAgent;
        }
      }, () => {});
    }
    return result;
  };
  proto.__waferUserAgent = true;
}

// A detached element made the driver exit. Patchright's
// ElementHandle.evaluateExpression starts adopting the handle into the
// evaluation's world and never awaits that promise (javascript.js:
// `context.adoptIfNeeded(this) === null`). When the page navigates during the
// call, the adoption's DOM.describeNode rejects with "Cannot find context with
// specified id", nothing handles it, and Node's default for an unhandled
// rejection killed the whole driver. Every later browser call then hung to its
// timeout: Alibaba's slider accepted, navigated during a locator.evaluate
// poll, and the search failed at 179s after three dead contexts (fetchaller,
// 2026-10-08). A CDP protocol error only reports a target or context that is
// gone, and the call that needed it has already settled, so it is dropped.
// Any other unhandled rejection still ends the driver, as before.
function isProtocolError(reason) {
  return Boolean(
    reason &&
      (reason.constructor && reason.constructor.name === 'ProtocolError' ||
        typeof reason.method === 'string' && 'type' in reason)
  );
}

process.on('unhandledRejection', (reason) => {
  if (isProtocolError(reason)) {
    return;
  }
  throw reason;
});

// A call that Chrome did not live to answer. When its connection closes,
// Playwright fails the calls in flight on its root session and on its pages'
// own (crConnection.js, _onClose), but not those on a session a client opened,
// such as the ones wafer reads pages through. Such a call never returned. They
// are failed here, once Playwright has told its own parts.
function patchConnectionEnd(exports) {
  const connection = exports && exports.CRConnection;
  const proto = connection && connection.prototype;
  if (!proto || typeof proto._onClose !== 'function' || proto.__waferEnd) {
    return;
  }
  const onClose = proto._onClose;
  proto._onClose = function (...args) {
    onClose.apply(this, args);
    Promise.resolve().then(() => {
      for (const session of [...this._sessions.values()]) {
        session.dispose();
      }
    });
  };
  proto.__waferEnd = true;
}

// A call to a tab whose process has died. Chrome tells every session of the tab
// and answers nothing on them any more, the calls in flight included. Playwright
// marks its own session as crashed then (crPage.js, _onTargetCrashed), but again
// not those a client opened, the only kind made with a listener. The mark fails
// later calls, and before Patchright 1.64 not the ones in flight.
function patchTabCrash(exports) {
  const session = exports && exports.CRSession;
  const proto = session && session.prototype;
  if (
    !proto || typeof proto._onMessage !== 'function' ||
    typeof proto._markAsCrashed !== 'function' || proto.__waferCrash
  ) {
    return;
  }
  const markAsCrashed = proto._markAsCrashed;
  proto._markAsCrashed = function (...args) {
    markAsCrashed.apply(this, args);
    for (const { error, reject } of this._callbacks.values()) {
      error.setMessage('Page crashed.');
      error.type = 'crashed';
      reject(error);
    }
    this._callbacks.clear();
  };
  const onMessage = proto._onMessage;
  proto._onMessage = function (message, ...rest) {
    if (message.method === 'Inspector.targetCrashed' && this._eventListener) {
      this._markAsCrashed();
    } else if (message.id && this._crashed && !this._callbacks.has(message.id)) {
      return undefined;
    }
    return onMessage.call(this, message, ...rest);
  };
  proto.__waferCrash = true;
}

function patchAll(exports) {
  try {
    patch(exports);
    patchSession(exports);
    patchConnectionEnd(exports);
    patchTabCrash(exports);
  } catch (e) {
    // Never break the driver over this.
  }
}

// Older Patchright (1.59) ships one file per module: patch what is required.
const load = Module._load;
Module._load = function () {
  const exports = load.apply(this, arguments);
  patchAll(exports);
  return exports;
};

// Newer Patchright (1.64) ships one bundle, lib/coreBundle.js, which exports
// none of these classes. Hand them over as the bundle is compiled, from the
// statement that follows CRSession in the crConnection module. If that moves,
// tests/test_hardened_launch.py::TestHardenedDriverEnv fails.
const BUNDLE = /[\\/]lib[\\/]coreBundle\.js$/;
const AFTER_CR_SESSION = /\n([ \t]*)CDPSession = class\b/;

globalThis.__waferBundle = (classes) => {
  globalThis.__waferClasses = classes; // read by the tests
  patchAll(classes);
};

// Chrome gone while a page is being set up. BrowserContext.newPage waits, with
// no deadline, for the page to call itself initialized, and a page whose
// context has closed returns without doing so (page.js, _markInitialized). So
// new_page() hung when Chrome crashed in it, and the solve with it, to its own
// timeout. Given the error, it fails like any other call on a lost browser.
const PAGE_MODULE = /[\\/]lib[\\/](coreBundle|server[\\/]page)\.js$/;
const LEFT_WAITING =
  /(if \(this\.browserContext\.isClosingOrClosed\(\)\)\s*)return;/;

// Nor did it when only the tab crashed. Playwright listens for that once Chrome
// has told it the tab's window, too late for a tab that dies at once, and a
// crash does not end its wait for the tab's first document (crPage.js).
const CR_PAGE_MODULE = /[\\/]lib[\\/](coreBundle|server[\\/]chromium[\\/]crPage)\.js$/;
const TAB_SETUP = /async _initialize\(hasUIWindow\) \{/;
const FAIL_WHEN_IT_CRASHES = `
    this._client.once('Inspector.targetCrashed', () => {
      this._client._markAsCrashed();
      this._firstNonInitialNavigationCommittedReject(new Error('Page crashed'));
    });`;

const compile = Module.prototype._compile;
Module.prototype._compile = function (content, filename, ...rest) {
  if (PAGE_MODULE.test(filename)) {
    content = content.replace(
      LEFT_WAITING,
      '$1return this._initializedPromise.resolve(error);',
    );
  }
  if (CR_PAGE_MODULE.test(filename)) {
    content = content.replace(TAB_SETUP, (start) => start + FAIL_WHEN_IT_CRASHES);
  }
  if (BUNDLE.test(filename)) {
    content = content.replace(
      AFTER_CR_SESSION,
      (match, indent) =>
        `\n${indent}globalThis.__waferBundle(` +
        `{ CRConnection, CRSession, ProtocolError });${match}`,
    );
  }
  return compile.call(this, content, filename, ...rest);
};
