// 覆盖图谱神经图谱数据层：复刻 neural-creator-dashboard 的 graph 布局/检索接口，
// 数据完全来自当前任务的 /api/tasks/{id}/coverage-graph（真实资产覆盖节点与覆盖关系），不含任何虚构内容。
import {T} from './theme';

export const KINDS = {
  core: {label: '覆盖空间', en: 'Core', color: T.kinds.core},
  folder: {label: '资产分组', en: 'Group', color: T.kinds.folder},
  company: {label: '公司', en: 'Companies', color: T.kinds.company},
  domain: {label: '域名', en: 'Domains', color: T.kinds.domain},
  ip: {label: '主机', en: 'Hosts', color: T.kinds.ip},
  service: {label: '服务', en: 'Services', color: T.kinds.service},
  endpoint: {label: '端点', en: 'Endpoints', color: T.kinds.endpoint},
  ghost: {label: '范围外', en: 'Context', color: T.kinds.ghost}
};

export const LINK_KINDS = {contain: '归属分组', asset: '覆盖关系'};
export const LINK_EN = {contain: 'Contains', asset: 'Coverage'};

export const MODULES = [
  {id: 'companies', title: '公司', en: 'Companies', kind: 'company', folder: 'f:companies', angle: 180, icon: 'works'},
  {id: 'domains', title: '域名', en: 'Domains', kind: 'domain', folder: 'f:domains', angle: -90, icon: 'concept'},
  {id: 'hosts', title: '主机', en: 'Hosts', kind: 'ip', folder: 'f:hosts', angle: 0, icon: 'methods'},
  {id: 'services', title: '服务', en: 'Services', kind: 'service', folder: 'f:services', angle: 35, icon: 'idea'},
  {id: 'endpoints', title: '端点', en: 'Endpoints', kind: 'endpoint', folder: 'f:endpoints', angle: 145, icon: 'draft'}
];

const FOLDERS = MODULES.map(m => ({id: m.folder, title: m.title, path: '/', angle: m.angle}));

export const CONTENT = new Set(MODULES.map(m => m.kind));

export const moduleOf = node => MODULES.find(m => m.kind === node?.kind) || null;

const RAW_KIND_LABEL = {
  company: '公司', root_domain: '根域名', subdomain: '子域名', ip: 'IP',
  service: '服务', app: 'App', endpoint: '端点'
};

const RAW_KIND_MODULE = {
  company: 'companies', root_domain: 'domains', subdomain: 'domains',
  ip: 'hosts', service: 'services', app: 'services', endpoint: 'endpoints'
};

export const rawKindLabel = rawKind => RAW_KIND_LABEL[rawKind] || rawKind || '资产';

export function nodeTitle(raw) {
  if (!raw) return '未命名资产';
  if (raw.kind === 'service') {
    const parts = [];
    if (raw.port) parts.push(':' + raw.port);
    if (raw.page_title) parts.push(raw.page_title);
    if (raw.status_code) parts.push(String(raw.status_code));
    if (parts.length) return parts.join(' · ');
  }
  if (raw.kind === 'endpoint' && raw.url) {
    try { return new URL(raw.url).pathname || '/'; } catch { /* 保留原始 label */ }
  }
  return raw.label || raw.domain || raw.ip || raw.url || ('资产 #' + (raw.asset_id ?? raw.key));
}

export function nodeShort(raw) {
  const t = nodeTitle(raw);
  if (t.length <= 24) return t;
  // 端点路径通常共享很长的前缀：保留尾部，让不同接口在列表/图谱里可区分。
  if (raw && raw.kind === 'endpoint') return '…' + t.slice(-23);
  return t.slice(0, 23) + '…';
}

// 构建神经图：core 光球 + 5 个资产分组（水母）+ 真实资产节点 + 真实覆盖边。
export function buildGraph(data, meta = {}) {
  const nodes = new Map();
  const add = n => { if (!nodes.has(n.id)) nodes.set(n.id, {tags: [], text: '', ...n}); return nodes.get(n.id); };
  const edges = new Map();
  const link = (s, t, kind, w = 1) => {
    if (!nodes.has(s) || !nodes.has(t) || s === t) return;
    const [a, b] = s < t ? [s, t] : [t, s];
    const key = a + '|' + b + '|' + kind;
    const e = edges.get(key) || {a, b, kind, ab: 0, ba: 0, w: 0};
    if (s === a) e.ab += 1; else e.ba += 1;
    e.w = Math.max(e.w, w);
    edges.set(key, e);
  };

  const title = (meta.title && String(meta.title).trim()) || '资产覆盖空间';
  add({id: 'core', kind: 'core', title, short: title, path: meta.subtitle || '', text: meta.subtitle || '', raw: null});
  for (const f of FOLDERS) {
    add({id: f.id, kind: 'folder', title: f.title, short: f.title, path: '/', text: '', moduleId: (MODULES.find(m => m.folder === f.id) || {}).id});
    link('core', f.id, 'contain');
  }

  for (const raw of (data && data.nodes) || []) {
    const moduleId = RAW_KIND_MODULE[raw.kind];
    const mod = MODULES.find(m => m.id === moduleId);
    if (!mod) continue;
    const id = raw.key || ('asset:' + (raw.asset_id ?? raw.label));
    const t = nodeTitle(raw);
    const s = nodeShort(raw);
    add({
      id, kind: mod.kind, rawKind: raw.kind, title: t, short: s,
      path: mod.title + '/' + s, folder: mod.folder, moduleId: mod.id,
      text: [t, raw.kind, rawKindLabel(raw.kind), raw.label, raw.domain, raw.root_domain, raw.ip, raw.url, raw.port, raw.service_type, raw.app_name, raw.page_title, raw.status_code].filter(v => v !== undefined && v !== null && v !== '').join(' '),
      tested: !!raw.tested, inScope: raw.in_scope !== false, ghost: raw.in_scope === false, raw
    });
    link(mod.folder, id, 'contain');
  }

  for (const e of (data && data.edges) || []) {
    if (!e || e.src === e.dst) continue;
    if (!nodes.has(e.src) || !nodes.has(e.dst)) continue;
    // 覆盖边方向为 子节点 src → 父节点 dst；这里按父子方向建立真实覆盖关系。
    link(e.dst, e.src, 'asset', 1);
  }

  const list = [...nodes.values()];
  const links = [...edges.values()].map(e => ({...e, both: e.ab > 0 && e.ba > 0, s: e.ab ? e.a : e.b, t: e.ab ? e.b : e.a}));
  for (const n of list) { n.out = 0; n.in = 0; n.deg = 0; n.mutual = 0; n.shared = []; }
  const idx = new Map(list.map(n => [n.id, n]));
  for (const l of links) {
    const A = idx.get(l.a), B = idx.get(l.b);
    if (l.kind === 'contain') continue;
    if (!A || !B) continue;
    A.deg++; B.deg++;
    if (l.both) { A.mutual++; B.mutual++; A.out++; B.out++; A.in++; B.in++; }
    else { const S = idx.get(l.s), T = idx.get(l.t); if (S) S.out++; if (T) T.in++; }
  }
  return {nodes: list, links, index: idx, meta};
}

export function neighbors(graph, id) {
  const best = new Map();
  const rank = x => (x.dir === 'mutual' ? 100 : 0) + x.link.w;
  for (const l of graph.links) {
    if ((l.a !== id && l.b !== id) || l.kind === 'contain') continue;
    const other = l.a === id ? l.b : l.a;
    const item = {id: other, link: l, dir: l.both ? 'mutual' : l.s === id ? 'out' : 'back'};
    const prev = best.get(other);
    if (!prev || rank(item) > rank(prev)) best.set(other, item);
  }
  const lists = {out: [], back: [], mutual: []};
  for (const x of best.values()) lists[x.dir].push({id: x.id, link: x.link});
  return lists;
}

export function latent() {
  return [];
}

export function stats(graph) {
  const content = graph.nodes.filter(n => CONTENT.has(n.kind));
  const real = graph.links.filter(l => l.kind !== 'contain');
  const inScope = content.filter(n => n.inScope);
  const tested = inScope.filter(n => n.tested);
  const untested = inScope.filter(n => !n.tested);
  return {
    content: content.length,
    links: real.length,
    mutual: 0,
    ghosts: content.filter(n => !n.inScope).length,
    tested: tested.length,
    untested: untested.length,
    inScope: inScope.length,
    coverage: inScope.length ? Math.round((tested.length / inScope.length) * 100) : 0
  };
}

// —— 布局：基于真实覆盖关系做力导向（保持参考仓库的锚点/弹簧参数） ——
function rng(seed) {
  let s = 0;
  for (const c of String(seed)) s = (s * 31 + c.charCodeAt(0)) >>> 0;
  return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);
}
const rad = d => (d * Math.PI) / 180;

export function forceLayout(graph) {
  const N = graph.nodes, idx = graph.index;
  // 内容节点按模块分组沿对应方向扇形铺开，避免大量端点/服务挤在一条射线上。
  const groups = new Map();
  for (const n of N) {
    if (!CONTENT.has(n.kind)) continue;
    const mod = MODULES.find(m => m.kind === n.kind);
    if (!mod) continue;
    if (!groups.has(mod.id)) groups.set(mod.id, []);
    groups.get(mod.id).push(n);
  }
  for (const [modId, group] of groups) {
    group.sort((a, b) => String(a.id).localeCompare(String(b.id)));
    const mod = MODULES.find(m => m.id === modId);
    const base = rad(mod ? mod.angle : 0);
    const span = Math.min(2.4, 0.55 + group.length * 0.045);
    group.forEach((n, i) => {
      const r = rng(n.id);
      const u = group.length > 1 ? i / (group.length - 1) - 0.5 : 0;
      const ang = base + u * span + (r() - 0.5) * 0.1;
      const R = 300 + (i % 4) * 34 + (r() - 0.5) * 18;
      n.x = Math.cos(ang) * R;
      n.y = Math.sin(ang) * R;
      n.vx = 0; n.vy = 0;
    });
  }
  for (const n of N) {
    if (CONTENT.has(n.kind)) continue;
    const r = rng(n.id);
    const f = FOLDERS.find(f => f.id === n.folder || f.id === n.id);
    const a = f ? [Math.cos(rad(f.angle)), Math.sin(rad(f.angle))] : null;
    const R = n.kind === 'core' ? 0 : n.kind === 'folder' ? 230 : 420;
    const base = a ? Math.atan2(a[1], a[0]) : r() * Math.PI * 2;
    const ang = base + (r() - 0.5) * (a ? 1.1 : 6.28);
    n.x = Math.cos(ang) * R * (0.8 + r() * 0.4);
    n.y = Math.sin(ang) * R * (0.8 + r() * 0.4);
    n.vx = 0; n.vy = 0;
    if (n.kind === 'core') { n.x = 0; n.y = 0; }
    else if (f) { n.x = a[0] * R; n.y = a[1] * R; }
  }
  // 预计算内容节点的扇形收拢点，避免在迭代循环里反复 indexOf。
  for (const [modId, group] of groups) {
    const mod = MODULES.find(m => m.id === modId);
    const base = rad(mod ? mod.angle : 0);
    const span = Math.min(2.4, 0.55 + group.length * 0.045);
    group.forEach((n, i) => {
      const u = group.length > 1 ? i / (group.length - 1) - 0.5 : 0;
      const ang = base + u * span;
      const R = 300 + (i % 4) * 34;
      n.__ax = Math.cos(ang) * R; n.__ay = Math.sin(ang) * R;
    });
  }
  const rest = {contain: 120, asset: 110};
  const strength = {contain: 0.05, asset: 0.07};
  // 节点越多迭代越少：在保证力导向观感的同时避免大图（>140 节点）卡住主线程。
  const iterations = N.length > 260 ? 70 : N.length > 140 ? 110 : 160;
  for (let it = 0; it < iterations; it++) {
    const alpha = 1 - it / iterations;
    for (let i = 0; i < N.length; i++) for (let j = i + 1; j < N.length; j++) {
      const A = N[i], B = N[j];
      let dx = B.x - A.x, dy = B.y - A.y, d2 = dx * dx + dy * dy || 0.01;
      const charge = 2200 * (A.kind === 'folder' && B.kind === 'folder' ? 3 : 1);
      const f = (charge / d2) * alpha, d = Math.sqrt(d2);
      dx /= d; dy /= d;
      A.vx -= dx * f; A.vy -= dy * f; B.vx += dx * f; B.vy += dy * f;
    }
    for (const l of graph.links) {
      const A = idx.get(l.a), B = idx.get(l.b);
      if (!A || !B) continue;
      const dx = B.x - A.x, dy = B.y - A.y, d = Math.hypot(dx, dy) || 0.01;
      const k = (d - (rest[l.kind] ?? 120)) * (strength[l.kind] ?? 0.05) * alpha;
      A.vx += (dx / d) * k; A.vy += (dy / d) * k;
      B.vx -= (dx / d) * k; B.vy -= (dy / d) * k;
    }
    for (const n of N) {
      if (n.kind === 'core') { n.x = 0; n.y = 0; n.vx = 0; n.vy = 0; continue; }
      if (CONTENT.has(n.kind)) {
        // 内容节点朝自己所在模块的扇形初始位置收拢（锚点由分组均匀分布给出）。
        const mod = MODULES.find(m => m.kind === n.kind);
        const base = rad(mod ? mod.angle : 0);
        const target = n.__anchor || (n.__anchor = (() => {
          const g = groups.get(mod?.id || '') || [n];
          const i = g.indexOf(n);
          const span = Math.min(2.4, 0.55 + g.length * 0.045);
          const u = g.length > 1 ? i / (g.length - 1) - 0.5 : 0;
          const ang = base + u * span;
          const R = 300 + (i % 4) * 34;
          return [Math.cos(ang) * R, Math.sin(ang) * R];
        })());
        n.vx += (target[0] - n.x) * 0.02; n.vy += (target[1] - n.y) * 0.02;
      } else {
        const f = FOLDERS.find(f => f.id === n.folder || f.id === n.id);
        if (f) {
          const R = n.kind === 'folder' ? 230 : 300;
          n.vx += (Math.cos(rad(f.angle)) * R - n.x) * 0.04;
          n.vy += (Math.sin(rad(f.angle)) * R - n.y) * 0.04;
        }
      }
      n.vx -= n.x * 0.0015; n.vy -= n.y * 0.0015;
      n.x += n.vx; n.y += n.vy; n.vx *= 0.58; n.vy *= 0.58;
    }
  }
  for (const n of N) { delete n.__ax; delete n.__ay; }
  return Object.fromEntries(N.map(n => [n.id, [n.x, n.y * 0.82]]));
}

// 本地规则检索（未调用 AI）：仅针对覆盖图谱数据。
export function askGraph(graph, question) {
  const q = String(question || '').trim();
  const ql = q.toLowerCase();
  const C = graph.nodes.filter(n => CONTENT.has(n.kind));
  const name = id => graph.index.get(id)?.short || graph.index.get(id)?.title || id;
  const cards = [];
  const pushItems = (card, items, meta) => {
    const ids = items.map(n => n.id);
    cards.push({...card, items: ids, meta, names: ids.map(name)});
  };
  if (/未测|没测|未覆盖|遗漏|没覆盖|untested|missing/.test(ql)) {
    const list = C.filter(n => n.inScope && !n.tested).sort((a, b) => b.deg - a.deg);
    pushItems({
      tone: list.length ? 'warn' : 'info', title: '未测试资产', en: 'Untested',
      text: list.length ? `任务范围内还有 ${list.length} 个资产尚未测试（按连接度排序，最多展示 8 个）。` : '任务范围内资产都已测试。'
    }, list.slice(0, 8), list.slice(0, 8).map(n => rawKindLabel(n.rawKind)));
  } else if (/范围外|上下文|不在范围|out.of.scope|scope/.test(ql)) {
    const list = C.filter(n => !n.inScope);
    pushItems({
      tone: list.length ? 'info' : 'info', title: '范围外上下文节点', en: 'Out of scope',
      text: list.length ? `${list.length} 个节点仅用于表达资产归属/覆盖关系，不在任务授权范围内。` : '没有范围外的上下文节点。'
    }, list.slice(0, 8), list.slice(0, 8).map(n => rawKindLabel(n.rawKind)));
  } else if (/端点|endpoint|url/.test(ql)) {
    const list = C.filter(n => n.kind === 'endpoint');
    pushItems({tone: 'info', title: '端点资产', en: 'Endpoints', text: `共 ${list.length} 个端点。`}, list.slice(0, 8));
  } else if (/服务|service|端口|port/.test(ql)) {
    const list = C.filter(n => n.kind === 'service');
    pushItems({tone: 'info', title: '服务资产', en: 'Services', text: `共 ${list.length} 个服务节点（含 App）。`}, list.slice(0, 8));
  } else if (/域名|domain/.test(ql)) {
    const list = C.filter(n => n.kind === 'domain');
    pushItems({tone: 'info', title: '域名资产', en: 'Domains', text: `共 ${list.length} 个域名节点（含根域名与子域名）。`}, list.slice(0, 8));
  } else if (/主机|ip|host/.test(ql)) {
    const list = C.filter(n => n.kind === 'ip');
    pushItems({tone: 'info', title: '主机资产', en: 'Hosts', text: `共 ${list.length} 个 IP 节点。`}, list.slice(0, 8));
  } else if (/公司|company/.test(ql)) {
    const list = C.filter(n => n.kind === 'company');
    pushItems({tone: 'info', title: '公司资产', en: 'Companies', text: `共 ${list.length} 个公司节点。`}, list.slice(0, 8));
  } else if (/核心|枢纽|连接|最多|关系|核心资产/.test(ql)) {
    const top = [...C].sort((a, b) => b.deg - a.deg).slice(0, 6);
    pushItems({
      tone: 'gold', title: '连接最多的资产', en: 'Most connected',
      text: '按覆盖关系连接数排序；连接数包含上级归属与下级资产。'
    }, top, top.map(n => `${n.deg} 条关系`));
  } else if (/覆盖率|覆盖进度|测试进度|进度/.test(ql)) {
    const s = stats(graph);
    cards.push({
      tone: 'gold', title: '覆盖进度', en: 'Coverage',
      text: `范围内 ${s.inScope} 个资产，已测试 ${s.tested} 个，未测试 ${s.untested} 个，覆盖率 ${s.coverage}%。`,
      items: [], names: []
    });
  } else {
    const words = q.replace(/[？?。，,！!]/g, ' ').split(/\s+/).filter(Boolean);
    const hits = C.map(n => {
      const hay = `${n.title} ${n.text || ''} ${n.path || ''}`.toLowerCase();
      const score = words.reduce((sum, w) => sum + (n.title.toLowerCase().includes(w) ? 3 : hay.includes(w) ? 1 : 0), 0);
      return {n, score};
    }).filter(x => x.score > 0).sort((a, b) => b.score - a.score).slice(0, 8).map(x => x.n);
    pushItems(hits.length
      ? {tone: 'info', title: `与「${q}」相关`, en: 'Search', text: `在资产名称与属性中找到 ${hits.length} 个匹配。`}
      : {tone: 'warn', title: '没有找到匹配', en: 'No match', text: '试试：哪些资产还没测试、未覆盖的端点、服务有哪些、只统计范围外节点。'}, hits);
  }
  return cards;
}
