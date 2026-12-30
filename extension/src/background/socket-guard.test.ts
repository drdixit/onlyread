import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Policy } from '../shared/types';
import { defaultPolicy } from './policy';
import { buildRules, buildSocketGuardRule, dnrReasonFor, SOCKET_GUARD_RULE_ID } from './rules';
import { resolveEffective } from './sites';
import { BINDING, guardConfig, guardedSocketHost, guardExpression, parseReport } from './socket-guard';

const withWhatsApp = (tweak: (p: Policy) => void = () => {}): Policy => {
  const p = defaultPolicy();
  p.enabled = true;
  p.sites = { whatsapp: { enabled: true } };
  tweak(p);
  p.effective = resolveEffective(p);
  return p;
};

describe('the WhatsApp profile', () => {
  it('guards its socket stanza by stanza and blocks it by rule until a tab is armed', () => {
    const p = withWhatsApp();
    expect(p.effective.socketGuardDomains).toEqual(['web.whatsapp.com']);
    expect(p.effective.websocketBlockDomains).toContain('web.whatsapp.com');
    const ws = buildRules(p).rules.find((r) => r.condition.resourceTypes?.includes('websocket'));
    expect(ws?.action.type).toBe('block');
    expect(dnrReasonFor('GET', 'wss://web.whatsapp.com/ws/chat', 'websocket', p.effective)).toBe('websocket');
  });

  it('is not guarded when switched off', () => {
    const p = withWhatsApp((x) => { x.sites = { whatsapp: { enabled: false } }; });
    expect(p.effective.socketGuardDomains).toEqual([]);
    expect(guardedSocketHost('https://web.whatsapp.com/', p)).toBe(false);
  });
});

describe('buildSocketGuardRule', () => {
  it('allows the site’s sockets in the armed tabs only, above the socket block', () => {
    const r = buildSocketGuardRule(['web.whatsapp.com'], [12, 3]);
    expect(r).toMatchObject({ id: SOCKET_GUARD_RULE_ID, priority: 200, action: { type: 'allow' } });
    expect(r!.condition).toEqual({ requestDomains: ['web.whatsapp.com'], resourceTypes: ['websocket'], tabIds: [3, 12] });
  });

  it('is none without an armed tab or a guarded domain', () => {
    expect(buildSocketGuardRule(['web.whatsapp.com'], [])).toBeNull();
    expect(buildSocketGuardRule([], [1])).toBeNull();
  });
});

describe('guardConfig', () => {
  it('lets read-tracking shapes through only with that setting on', () => {
    expect(guardConfig('whatsapp', withWhatsApp((p) => { p.allowReadTracking = false; })).allow).toEqual([]);
    const on = guardConfig('whatsapp', withWhatsApp((p) => { p.allowReadTracking = true; }));
    expect(on.allow).toContain('whatsapp:receipt:w[read]');
    expect(on.allow).toContain('whatsapp:chatstate:w[composing]');
    expect(on).toMatchObject({ mode: 'enforce', hosts: ['web.whatsapp.com'], binding: BINDING });
  });

  it('carries the mode', () => {
    expect(guardConfig('whatsapp', withWhatsApp((p) => { p.mode = 'monitor'; })).mode).toBe('monitor');
  });
});

describe('guardedSocketHost', () => {
  it('knows the site’s page and its blob: workers', () => {
    const p = withWhatsApp();
    expect(guardedSocketHost('https://web.whatsapp.com/', p)).toBe(true);
    expect(guardedSocketHost('blob:https://web.whatsapp.com/1f2e', p)).toBe(true);
    expect(guardedSocketHost('https://www.whatsapp.com/', p)).toBe(false);
  });
});

describe('parseReport', () => {
  it('takes the guard’s reports and nothing else', () => {
    expect(parseReport(BINDING, '{"shape":"whatsapp:message:w[text]","enforced":true}')).toEqual({ shape: 'whatsapp:message:w[text]', enforced: true });
    expect(parseReport('other', '{"shape":"whatsapp:message:w[text]"}')).toBeUndefined();
    expect(parseReport(BINDING, '{"shape":"<img src=x>"}')).toBeUndefined();
    expect(parseReport(BINDING, 'not json')).toBeUndefined();
  });
});

describe('guardExpression', () => {
  it('hands the guard its configuration as a parameter, not a page global', () => {
    const expr = guardExpression('report(orSocketConfig.mode)', guardConfig('whatsapp', withWhatsApp()));
    expect(expr.startsWith('(function (orSocketConfig) {')).toBe(true);
    expect(expr).toContain('"mode":"enforce"');
  });
});

describe('arming a tab', () => {
  it('turns the Page domain on before registering the script, checks the guard is in the page, and only then arms', async () => {
    const { onTabHeld, armedTabs, onTabReleased } = await import('./socket-guard');
    const { S } = await import('./state');
    const before = S.policy;
    S.policy = withWhatsApp();
    const calls: string[] = [];
    let inPage = true;
    const send = async (_t: unknown, method: string, params?: { expression?: string }) => {
      calls.push(method);
      if (method === 'Page.addScriptToEvaluateOnNewDocument') return { identifier: '1' };
      if (method === 'Runtime.evaluate') return { result: { value: params?.expression?.startsWith('typeof') ? inPage : undefined } };
      return {};
    };
    const stubs = installChromeStubs();
    try {
      await onTabHeld(7, 'https://web.whatsapp.com/', send, () => {});
      expect(calls.indexOf('Page.enable')).toBeGreaterThanOrEqual(0);
      expect(calls.indexOf('Page.enable')).toBeLessThan(calls.indexOf('Page.addScriptToEvaluateOnNewDocument'));
      expect(armedTabs()).toContain(7);
      onTabReleased(7, () => {});
      // The guard is not in the page after injection: the tab stays unarmed, its socket refused.
      inPage = false;
      await onTabHeld(8, 'https://web.whatsapp.com/', send, () => {});
      expect(armedTabs()).not.toContain(8);
    } finally { stubs(); S.policy = before; }
  });
});

describe('Telegram\'s HTTP channel', () => {
  it('goes through checked once the guard is in every worker; refused, apart from other refusals, while one is still getting it', async () => {
    const { onTabHeld, onTabReleased, workerStarting, guardedChannel, guardStarting } = await import('./socket-guard');
    const { S } = await import('./state');
    const before = S.policy;
    S.policy = withWhatsApp((p) => { p.sites = { telegram: { enabled: true } }; });
    const send = async (_t: unknown, method: string, params?: { expression?: string }) => {
      if (method === 'Page.addScriptToEvaluateOnNewDocument') return { identifier: '1' };
      if (method === 'Runtime.evaluate') return { result: { value: params?.expression?.startsWith('typeof') ? true : undefined } };
      return {};
    };
    const stubs = installChromeStubs();
    const post = { tabId: 9, method: 'POST', url: 'https://venus.web.telegram.org/apiw1', path: '/apiw1' };
    try {
      await onTabHeld(9, 'https://web.telegram.org/k/', send, () => {});
      expect([guardedChannel(post), guardStarting(post)]).toEqual([true, false]);
      await workerStarting(9, 's1', 'https://web.telegram.org/k/index.worker.js', send);
      expect([guardedChannel(post), guardStarting(post)]).toEqual([false, true]);
      // Not the channel: another path, a GET, another tab.
      expect(guardStarting({ ...post, path: '/other' })).toBe(false);
      expect(guardStarting({ ...post, method: 'GET' })).toBe(false);
      expect(guardStarting({ ...post, tabId: 10 })).toBe(false);
      onTabReleased(9, () => {});
      expect([guardedChannel(post), guardStarting(post)]).toEqual([false, false]);
    } finally { stubs(); S.policy = before; }
  });
});

describe('switching a guarded site off', () => {
  it('reloads the tabs that carried the guard on that site, and no others', async () => {
    const { tabsToReloadOnGuardOff } = await import('./socket-guard');
    const both = withWhatsApp((p) => { p.sites = { telegram: { enabled: true }, whatsapp: { enabled: true } }; });
    const tgOff = withWhatsApp();
    const off = { ...both, enabled: false };
    const tabs = [{ id: 1, url: 'https://web.telegram.org/k/' }, { id: 2, url: 'https://web.whatsapp.com/' }, { id: 3, url: 'https://example.com/' }, { id: 4 }];
    expect(tabsToReloadOnGuardOff(both, tgOff, tabs)).toEqual([1]);
    expect(tabsToReloadOnGuardOff(both, off, tabs)).toEqual([1, 2]);
    expect(tabsToReloadOnGuardOff(both, both, tabs)).toEqual([]);
    expect(tabsToReloadOnGuardOff(tgOff, both, tabs)).toEqual([]); // switched on: the sweep's business, not this
  });
});

describe('the worker lifecycle', () => {
  const WA = 'https://web.whatsapp.com/';
  const TG = 'https://web.telegram.org/k/';
  const WA_WORKER = 'https://web.whatsapp.com/worker.js';
  const REPORT_MS = 1500;
  type Target = { tabId?: number; sessionId?: string };
  type Call = { tabId?: number; sessionId?: string; method: string; params: { expression?: string; source?: string; identifier?: string } };

  let guard: typeof import('./socket-guard');
  let state: typeof import('./state')['S'];
  let restore: () => void;
  let calls: Call[];
  let logs: string[];
  /** The pages and workers that carry the guard, and the ones an injection does not take in. */
  let carrying: Set<string>;
  let refusing: Set<string>;
  /** The tabs the session rule lets sockets through in, and the sites it does so for. */
  let open: number[];
  let openTo: string[];
  let tabUrls: Record<number, string>;
  let scripts: number;

  const key = (t: Target) => t.sessionId ?? `tab ${t.tabId}`;
  const log = (tabId: number, msg: string) => { logs.push(`${tabId} ${msg}`); };
  const send = async (t: Target, method: string, params: Call['params'] = {}) => {
    calls.push({ tabId: t.tabId, sessionId: t.sessionId, method, params });
    if (method === 'Page.addScriptToEvaluateOnNewDocument') return { identifier: `script-${++scripts}` };
    if (method !== 'Runtime.evaluate') return {};
    if (params.expression?.startsWith('typeof')) return { result: { value: carrying.has(key(t)) } };
    if (!refusing.has(key(t))) carrying.add(key(t));
    return { result: {} };
  };
  /** The guard's expressions run in a page or worker (not the check for it). */
  const injected = (target: string) => calls.filter((c) => key(c) === target && c.method === 'Runtime.evaluate' && !c.params.expression?.startsWith('typeof'));
  const methods = (tabId: number) => calls.filter((c) => c.tabId === tabId).map((c) => c.method);
  /** Arms a tab, then forgets how: a test sees only what comes after. */
  const arm = async (tabId: number, url = WA) => {
    await guard.onTabHeld(tabId, url, send, log);
    expect(open).toContain(tabId);
    calls = [];
    logs = [];
  };
  const settle = () => vi.advanceTimersByTimeAsync(0);

  beforeEach(async () => {
    // A fresh module each time: no tab, worker or report of another test is left in it.
    vi.resetModules();
    guard = await import('./socket-guard');
    ({ S: state } = await import('./state'));
    state.policy = withWhatsApp();
    calls = [];
    logs = [];
    carrying = new Set();
    refusing = new Set();
    open = [];
    openTo = [];
    tabUrls = {};
    scripts = 0;
    restore = installChromeStubs();
    const c = (globalThis as unknown as { chrome: Record<string, unknown> }).chrome;
    c.declarativeNetRequest = {
      getSessionRules: async () => [],
      updateSessionRules: async (u: { addRules?: { condition: { tabIds?: number[]; requestDomains?: string[] } }[] }) => {
        open = u.addRules?.[0]?.condition.tabIds ?? [];
        openTo = u.addRules?.[0]?.condition.requestDomains ?? [];
      },
    };
    c.tabs = { get: async (id: number) => { if (!tabUrls[id]) throw new Error('No tab'); return { id, url: tabUrls[id] }; } };
    vi.useFakeTimers();
  });
  afterEach(() => { vi.useRealTimers(); restore(); });

  describe('workerScriptPrefix', () => {
    it('is the guard with its configuration for a guarded site, and undefined elsewhere', async () => {
      const prefix = await guard.workerScriptPrefix(WA_WORKER);
      expect(prefix).toContain('/* guard */');
      expect(prefix).toContain('"hosts":["web.whatsapp.com"]');
      expect(await guard.workerScriptPrefix('https://example.com/worker.js')).toBeUndefined();
      // Telegram has a guard, but its site is not switched on here.
      expect(await guard.workerScriptPrefix('https://web.telegram.org/k/worker.js')).toBeUndefined();
    });
  });

  describe('isReady', () => {
    it('takes a guard reporting in through the binding and nothing else', () => {
      expect(guard.isReady(BINDING, '{"ready":true}')).toBe(true);
      expect(guard.isReady('other', '{"ready":true}')).toBe(false);
      expect(guard.isReady(BINDING, '{"ready":"true"}')).toBe(false);
      expect(guard.isReady(BINDING, '{"shape":"whatsapp:message:w[text]"}')).toBe(false);
      expect(guard.isReady(BINDING, 'null')).toBe(false);
      expect(guard.isReady(BINDING, 'not json')).toBe(false);
    });
  });

  describe('onWorker', () => {
    it('holds the tab’s sockets until the worker reports in, and then injects nothing', async () => {
      await arm(1);
      await guard.workerStarting(1, 'w', WA_WORKER, send);
      expect(open).toEqual([]);
      const done = guard.onWorker(1, 'w', WA_WORKER, send, log);
      await vi.advanceTimersByTimeAsync(REPORT_MS - 1);
      expect(open).toEqual([]);
      guard.onReady('w');
      await done;
      await settle();
      expect(open).toEqual([1]);
      expect(injected('w')).toEqual([]);
      // Registered: it hears of a configuration change.
      await guard.reconfigure(send, log);
      expect(injected('w')).toHaveLength(1);
    });

    it('takes a report that came before it was asked for, without waiting', async () => {
      await arm(1);
      guard.onReady('w');
      await guard.onWorker(1, 'w', WA_WORKER, send, log);
      expect(vi.getTimerCount()).toBe(0);
      await guard.reconfigure(send, log);
      expect(injected('w')).toHaveLength(1);
    });

    it('waits for every starting worker before it opens the tab’s sockets', async () => {
      await arm(1);
      await guard.workerStarting(1, 'a', WA_WORKER, send);
      await guard.workerStarting(1, 'b', WA_WORKER, send);
      guard.onReady('a');
      await guard.onWorker(1, 'a', WA_WORKER, send, log);
      await settle();
      expect(open).toEqual([]);
      guard.onReady('b');
      await guard.onWorker(1, 'b', WA_WORKER, send, log);
      await settle();
      expect(open).toEqual([1]);
    });

    it('puts the guard in through the session of a worker that does not report in time', async () => {
      await arm(1);
      await guard.workerStarting(1, 'w', WA_WORKER, send);
      const done = guard.onWorker(1, 'w', `blob:${WA}1f2e`, send, log);
      await vi.advanceTimersByTimeAsync(REPORT_MS - 1);
      expect(injected('w')).toEqual([]);
      await vi.advanceTimersByTimeAsync(1);
      await done;
      await settle();
      expect(injected('w')).toHaveLength(1);
      expect(logs).toEqual(['1 socket-guard-worker-injected']);
      expect(open).toEqual([1]);
      await guard.reconfigure(send, log);
      expect(injected('w')).toHaveLength(2);
    });

    it('leaves the tab armed when the worker never runs', async () => {
      await arm(1);
      await guard.workerStarting(1, 'w', WA_WORKER, send);
      const done = guard.onWorker(1, 'w', WA_WORKER, send, log, async () => false);
      await vi.advanceTimersByTimeAsync(REPORT_MS);
      await done;
      await settle();
      expect(logs).toEqual(['1 socket-guard-worker-never-ran']);
      expect(injected('w')).toEqual([]);
      expect(guard.armedTabs()).toEqual([1]);
      expect(open).toEqual([1]);
      await guard.reconfigure(send, log);
      expect(injected('w')).toEqual([]);
    });

    it('disarms the tab when the guard is not in the worker after injection', async () => {
      await arm(1);
      await arm(2);
      refusing.add('w');
      const done = guard.onWorker(1, 'w', WA_WORKER, send, log);
      await vi.advanceTimersByTimeAsync(REPORT_MS);
      await done;
      expect(logs).toEqual([expect.stringMatching(/^1 socket-guard-disarmed:worker-inject-failed:/)]);
      expect(guard.armedTabs()).toEqual([2]);
      expect(open).toEqual([2]);
    });

    it('leaves a worker of an unguarded site alone', async () => {
      await arm(1);
      await guard.onWorker(1, 'w', 'https://example.com/worker.js', send, log);
      expect(calls).toEqual([]);
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  describe('onWorkerGone', () => {
    it('ends a pending wait at once, with no injection into the worker that left', async () => {
      await arm(1);
      await guard.workerStarting(1, 'w', WA_WORKER, send);
      calls = [];
      const done = guard.onWorker(1, 'w', WA_WORKER, send, log);
      guard.onWorkerGone(1, 'w');
      await done; // no timer is advanced: a wait left to time out would hang here
      await settle();
      expect(vi.getTimerCount()).toBe(0);
      expect(calls).toEqual([]);
      expect(logs).toEqual([]);
      expect(open).toEqual([1]);
      await guard.reconfigure(send, log);
      expect(injected('w')).toEqual([]);
    });

    it('drops the worker and its report', async () => {
      await arm(1);
      guard.onReady('w');
      await guard.onWorker(1, 'w', WA_WORKER, send, log);
      guard.onWorkerGone(1, 'w');
      await guard.reconfigure(send, log);
      expect(injected('w')).toEqual([]);
      // The old report does not vouch for a worker that comes under the same session.
      const done = guard.onWorker(1, 'w', WA_WORKER, send, log);
      await vi.advanceTimersByTimeAsync(REPORT_MS);
      await done;
      expect(injected('w')).toHaveLength(1);
    });
  });

  describe('committed', () => {
    it('refuses an armed tab’s sockets until the new document is seen to carry the guard', async () => {
      await arm(1);
      carrying.delete('tab 1');
      guard.committed(1, WA, true, send, log);
      await settle();
      expect(open).toEqual([]);
      carrying.add('tab 1'); // the registered script ran, late
      await vi.advanceTimersByTimeAsync(50);
      expect(open).toEqual([1]);
      expect(logs).toEqual([]);
      expect(injected('tab 1')).toEqual([]);
    });

    it('puts the guard back in a new document that does not have it', async () => {
      await arm(1);
      carrying.delete('tab 1');
      guard.committed(1, WA, true, send, log);
      await vi.advanceTimersByTimeAsync(1299); // the checks come after 0, 50, 250 and 1000 ms
      expect(open).toEqual([]);
      expect(injected('tab 1')).toEqual([]);
      await vi.advanceTimersByTimeAsync(1);
      expect(logs).toEqual(['1 socket-guard-disarmed:missing-after-navigation', '1 socket-guard-armed:whatsapp']);
      expect(injected('tab 1')).toHaveLength(1);
      expect(open).toEqual([1]);
    });

    it('stops checking a tab released meanwhile', async () => {
      await arm(1);
      carrying.delete('tab 1');
      guard.committed(1, WA, true, send, log);
      await settle();
      guard.onTabReleased(1, log);
      await vi.advanceTimersByTimeAsync(2000);
      expect(injected('tab 1')).toEqual([]);
      expect(guard.armedTabs()).toEqual([]);
      expect(open).toEqual([]);
    });

    it('arms a held tab that lands on a guarded site from elsewhere, and only a held one', async () => {
      await guard.onTabHeld(1, 'https://example.com/', send, log);
      guard.committed(1, 'https://example.com/next', true, send, log);
      guard.committed(2, WA, false, send, log);
      await settle();
      expect(calls).toEqual([]);
      guard.committed(1, WA, true, send, log);
      await vi.waitFor(() => expect(open).toEqual([1]));
      expect(guard.armedTabs()).toEqual([1]);
      expect(logs).toEqual(['1 socket-guard-armed:whatsapp']);
    });
  });

  describe('reconfigure', () => {
    it('gives an armed tab’s page, workers and next documents the new configuration', async () => {
      await arm(1);
      guard.onReady('w');
      await guard.onWorker(1, 'w', WA_WORKER, send, log);
      state.policy = withWhatsApp((p) => { p.mode = 'monitor'; });
      await guard.reconfigure(send, log);
      expect(calls.find((c) => c.method === 'Page.removeScriptToEvaluateOnNewDocument')?.params.identifier).toBe('script-1');
      expect(calls.find((c) => c.method === 'Page.addScriptToEvaluateOnNewDocument')?.params.source).toContain('"mode":"monitor"');
      for (const target of ['tab 1', 'w']) expect(injected(target).map((c) => c.params.expression)).toEqual([expect.stringContaining('"mode":"monitor"')]);
      // The next change takes out the script this one registered.
      calls = [];
      await guard.reconfigure(send, log);
      expect(calls.find((c) => c.method === 'Page.removeScriptToEvaluateOnNewDocument')?.params.identifier).toBe('script-2');
    });

    it('arms the held tabs of a site switched on, and no other held tab', async () => {
      await arm(1);
      tabUrls = { 1: WA, 2: TG, 3: 'https://example.com/' }; // tab 4 is gone
      state.policy = withWhatsApp((p) => { p.sites = { whatsapp: { enabled: true }, telegram: { enabled: true } }; });
      await guard.reconfigure(send, log, [1, 2, 3, 4]);
      expect(logs).toEqual(['2 socket-guard-armed:telegram']);
      expect(guard.armedTabs()).toEqual([1, 2]);
      expect(open).toEqual([1, 2]);
      expect([...methods(3), ...methods(4)]).toEqual([]);
    });

    it('disarms only the tab it could not reach', async () => {
      await arm(1);
      await arm(2);
      const failing = async (t: Target, method: string, params?: Call['params']) => {
        if (t.tabId === 1) throw new Error('detached');
        return send(t, method, params);
      };
      await guard.reconfigure(failing, log);
      expect(logs).toEqual(['1 socket-guard-disarmed:reconfigure-failed:detached']);
      expect(open).toEqual([2]);
    });

    it('closes the sockets of a site switched off, whose tabs alone are the ones to reload', async () => {
      const both = withWhatsApp((p) => { p.sites = { whatsapp: { enabled: true }, telegram: { enabled: true } }; });
      state.policy = both;
      await arm(1);
      expect(openTo).toContain('web.whatsapp.com');
      const off = withWhatsApp((p) => { p.sites = { whatsapp: { enabled: false }, telegram: { enabled: true } }; });
      state.policy = off;
      await guard.reconfigure(send, log, [1]);
      expect(openTo).not.toContain('web.whatsapp.com');
      expect(guard.tabsToReloadOnGuardOff(both, off, [{ id: 1, url: WA }, { id: 2, url: TG }, { id: 3, url: 'https://example.com/' }])).toEqual([1]);
    });
  });
});

/** chrome.* as the arming path uses it: the hook file, the session rule and the policy in force. */
function installChromeStubs(): () => void {
  const g = globalThis as Record<string, unknown>;
  const prev = { chrome: g.chrome, fetch: g.fetch };
  g.chrome = {
    runtime: { getURL: (p: string) => `chrome-extension://x/${p}` },
    declarativeNetRequest: { getSessionRules: async () => [], updateSessionRules: async () => {} },
  };
  g.fetch = async () => new Response('/* guard */');
  return () => { g.chrome = prev.chrome; g.fetch = prev.fetch; };
}
