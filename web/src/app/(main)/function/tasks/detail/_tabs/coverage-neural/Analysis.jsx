import React, {useEffect, useMemo, useState} from 'react';
import {KINDS, CONTENT, neighbors, askGraph, rawKindLabel} from './coverage-graph';
import {Icon} from './icons';
import {api} from '@/lib/api';

const fmt = (v, d = 0) => v == null || Number.isNaN(v) ? '—' : Number(v).toLocaleString('zh-CN', {minimumFractionDigits: d, maximumFractionDigits: d});
const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export function Count({value, decimals = 0, suffix = ''}) {
  const [v, setV] = useState(reducedMotion() ? value : 0);
  useEffect(() => {
    if (value == null || reducedMotion()) { setV(value); return; }
    let raf; const t0 = performance.now();
    const run = now => { const p = Math.min(1, (now - t0) / 1000); setV(value * (1 - Math.pow(1 - p, 3))); if (p < 1) raf = requestAnimationFrame(run); };
    raf = requestAnimationFrame(run);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <>{fmt(v, decimals)}{value != null && suffix}</>;
}

function Bars({bars}) {
  const max = Math.max(...bars.map(b => b.v || 0), 1e-6);
  return <div className="bars" aria-hidden="true">{bars.map((b, i) => <i key={i} className={b.on ? 'on' : ''} title={b.label} style={{'--h': Math.max(0.06, (b.v || 0) / max), animationDelay: 120 + i * 28 + 'ms'}}/>)}</div>;
}

function Metric({label, en, value, decimals = 1, suffix = '%', level, delta, deltaEn, bars}) {
  return <section className="an-metric">
    <header><span>{label} <em>{en}</em></span>{level && <b className={`lvl lvl-${level[2]}`}>{level[0]} <em>{level[1]}</em></b>}</header>
    <div className="an-metric-body">
      <strong><Count value={value} decimals={decimals} suffix={suffix}/></strong>
      {delta && <small className={String(delta).startsWith('-') ? 'down' : 'up'}>{delta}<em>{deltaEn}</em></small>}
      <Bars bars={bars}/>
    </div>
  </section>;
}

function Tiles({tiles}) {
  return <div className="an-tiles">{tiles.map(([icon, v, zh, en, d], i) => <div className="an-tile" key={zh} style={{animationDelay: 200 + i * 70 + 'ms'}}>
    <span className="t-icon"><Icon name={icon} size={16}/></span>
    <strong>{typeof v === 'number' ? <Count value={v} decimals={d || 0}/> : v}</strong>
    <p>{zh}<em>{en}</em></p>
  </div>)}</div>;
}

function Chip({graph, id, onGo, sub}) {
  const n = graph.index.get(id);
  if (!n) return null;
  const go = CONTENT.has(n.kind);
  const body = <>{n.short || n.title}{sub && <small>{sub}</small>}</>;
  return go ? <button className="chip" style={{'--kc': KINDS[n.kind].color}} onClick={() => onGo(id)}>{body}</button>
    : <span className={`chip static ${n.ghost ? 'ghost' : ''}`} style={{'--kc': KINDS[n.kind].color}}>{body}</span>;
}

function Links({graph, node, onGo}) {
  const nb = useMemo(() => neighbors(graph, node.id), [graph, node.id]);
  const groups = [
    ['下级资产', 'Children', '→', [...nb.out].sort((a, b) => b.link.w - a.link.w), () => '覆盖关系'],
    ['上级归属', 'Parents', '←', [...nb.back].sort((a, b) => b.link.w - a.link.w), () => '覆盖关系']
  ].filter(g => g[3].length);
  if (!groups.length) return null;
  return <section className="an-section">
    <h3>覆盖关系 <em>Coverage links</em></h3>
    {groups.map(([zh, en, arrow, list, sub]) => <div className="link-group" key={zh}>
      <p><i>{arrow}</i>{zh} <em>{en}</em><b>{list.length}</b></p>
      <div className="chip-row">{list.slice(0, 14).map(l => <Chip key={l.id} graph={graph} id={l.id} onGo={onGo} sub={sub(l)}/>)}{list.length > 14 && <span className="chip static more">+{list.length - 14}</span>}</div>
    </div>)}
  </section>;
}

function Insights({items}) {
  if (!items.length) return null;
  return <section className="an-section">
    <h3><Icon name="spark" size={14}/>图谱分析 <em>Graph insights</em></h3>
    {items.map(([title, en, text, tone], i) => <article key={i} className={`insight tone-${tone || 'info'}`} style={{animationDelay: 380 + i * 90 + 'ms'}}>
      <h4>{title} <em>{en}</em></h4><p>{text}</p>
    </article>)}
  </section>;
}

function RefSection({refs}) {
  if (!refs) return null;
  const groups = [['intents', '关联意图', 'Intents'], ['facts', '关联事实', 'Facts'], ['findings', '关联发现', 'Findings']]
    .map(([key, zh, en]) => [key, zh, en, refs[key] || []]).filter(g => g[3].length);
  if (!groups.length) return null;
  return <section className="an-section">
    <h3>关联信息 <em>Linked records</em></h3>
    {groups.map(([key, zh, en, list]) => <div className="link-group" key={key}>
      <p><i>•</i>{zh} <em>{en}</em><b>{list.length}</b></p>
      <div className="chip-row">{list.slice(0, 8).map(r => <span key={`${key}-${r.id}`} className="chip static" title={r.summary || r.state || ''}>{r.summary || r.state || ('#' + r.id)}{r.inherited ? <small>继承自 #{r.source_task_id} · 只读</small> : null}</span>)}{list.length > 8 && <span className="chip static more">+{list.length - 8}</span>}</div>
    </div>)}
  </section>;
}

function AskBox({graph, node, onGo}) {
  const [q, setQ] = useState('');
  const [res, setRes] = useState(null);
  return <div className="an-ask">
    {res && <div className="an-ask-res">{res.map((c, i) => <div key={i} className={`ask-card mini tone-${c.tone}`}>
      <h4>{c.title} <em>{c.en}</em></h4><p>{c.text}</p>
      {c.items?.length > 0 && <div className="chip-row">{c.items.slice(0, 6).map(id => <Chip key={id} graph={graph} id={id} onGo={onGo}/>)}</div>}
    </div>)}</div>}
    <form onSubmit={e => { e.preventDefault(); if (q.trim()) setRes(askGraph(graph, q, node.id)); }}>
      <input value={q} onChange={e => setQ(e.target.value)} placeholder="追问这条资产… Ask about this asset" aria-label="追问这条资产"/>
      <button aria-label="提交"><Icon name="send" size={15}/></button>
    </form>
    <div className="an-ask-foot"><span><Icon name="agent" size={13}/>覆盖图谱 <em>Coverage graph</em></span><span><Icon name="spark" size={13}/>本地分析 <em>Local analysis</em></span></div>
  </div>;
}

function analyze(graph, node, refs) {
  const C = graph.nodes.filter(n => CONTENT.has(n.kind));
  const same = C.filter(n => n.kind === node.kind);
  const avg = same.reduce((s, n) => s + n.deg, 0) / (same.length || 1);
  const diff = node.deg - avg;
  const pct = same.length > 1 ? 100 * same.filter(n => n.deg <= node.deg).length / same.length : 100;
  const raw = node.raw || {};
  const rawLabel = rawKindLabel(node.rawKind);
  const metric = {
    label: '连接度', en: 'Connectivity', value: pct, decimals: 0, suffix: '%',
    level: pct >= 80 ? ['枢纽', 'Hub', 'high'] : pct >= 50 ? ['活跃', 'Active', 'mid'] : ['边缘', 'Edge', 'low'],
    delta: `${diff >= 0 ? '+' : ''}${diff.toFixed(1)} 条`, deltaEn: diff >= 0 ? 'above average' : 'below average',
    bars: [...same].sort((a, b) => a.deg - b.deg).map(c => ({v: c.deg, on: c.id === node.id, label: c.short}))
  };
  const all = [
    ['资产类型', 'Kind', rawLabel],
    ['资产 ID', 'Asset ID', raw.asset_id != null ? '#' + raw.asset_id : '—'],
    ['域名', 'Domain', raw.domain || '—'],
    ['根域名', 'Root domain', raw.root_domain || '—'],
    ['IP', 'IP', raw.ip || '—'],
    ['端口', 'Port', raw.port ? String(raw.port) : '—'],
    ['状态码', 'Status', raw.status_code ? String(raw.status_code) : '—'],
    ['服务类型', 'Service', raw.service_type || '—'],
    ['App', 'App', raw.app_name || '—'],
    ['页面标题', 'Title', raw.page_title || '—'],
    ['URL', 'URL', raw.url || '—'],
    ['授权范围', 'Scope', node.inScope ? '范围内' : '范围外上下文'],
    ['覆盖关系', 'Links', `${node.out} 下级 / ${node.in} 上级`]
  ];
  const insights = [
    ['覆盖状态', 'Coverage', !node.inScope ? '该节点仅用于表达资产归属/覆盖关系，不在任务授权范围内。' : node.tested ? '该资产已测试，可作为覆盖证据。' : '该资产在范围内但尚未测试，可按覆盖计划推进。', !node.inScope ? 'muted' : node.tested ? 'gold' : 'warn'],
    ['归属关系', 'Relations', `${node.in} 个上级归属节点，${node.out} 个下级资产节点。`, 'info'],
    ...(refs && refs.findings.length ? [['关联发现', 'Findings', `本资产关联 ${refs.findings.length} 条发现记录。`, 'gold']] : []),
    ...(refs && refs.facts.length ? [['关联事实', 'Facts', refs.facts.slice(0, 3).map(f => f.summary || f.state).filter(Boolean).join('；'), 'info']] : [])
  ];
  return {
    badge: [rawLabel, 'Asset'],
    status: [raw.domain, raw.ip, raw.port ? ':' + raw.port : '', raw.url].filter(Boolean).join(' · ') || node.path || '—',
    metric, tiles: [
      ['link', refs?.intents?.length ?? 0, '关联意图', 'Intents'],
      ['spark', refs?.facts?.length ?? 0, '关联事实', 'Facts'],
      ['eye', refs?.findings?.length ?? 0, '关联发现', 'Findings'],
      ['check', node.tested ? 1 : 0, '已测试', 'Tested']
    ], all, insights
  };
}

export function Analysis({graph, node, module, onGo, onClose}) {
  const taskId = graph.meta?.taskId;
  const assetId = node?.raw?.asset_id;
  const [refs, setRefs] = useState(null);
  useEffect(() => {
    setRefs(null);
    if (!taskId || !assetId) return;
    let cancelled = false;
    api.taskAssetRefs(taskId, assetId).then(r => { if (!cancelled) setRefs(r); }).catch(() => { if (!cancelled) setRefs(null); });
    return () => { cancelled = true; };
  }, [taskId, assetId]);
  const a = useMemo(() => analyze(graph, node, refs), [graph, node, refs]);
  const color = KINDS[node.kind]?.color || KINDS.ghost.color;
  return <div className="analysis glass" style={{'--kc': color}} role="region" aria-label={`${node.title} 的分析`}>
    <p className="an-float">资产分析 <em>Analysis overview</em> · {module?.title || KINDS[node.kind]?.label} {module?.en || ''}</p>
    <div className="an-scroll">
      <header className="an-head">
        <span className="an-cat"><span className="an-cat-icon"><Icon name={module?.icon || 'file'} size={15}/></span>{module?.title || KINDS[node.kind]?.label}<em>{module?.en || ''}</em></span>
        <button className="icon-btn" onClick={onClose} aria-label="关闭分析"><Icon name="close" size={15}/></button>
      </header>
      <div className="an-title-row">
        <div>
          <h2>{node.short || node.title}</h2>
          {node.short && node.short !== node.title && <p className="an-full">{node.title}</p>}
        </div>
      </div>
      <div className="an-status">
        <span className="badge">{a.badge[0]} <em>{a.badge[1]}</em></span>
        <p>{a.status}</p>
      </div>
      <Metric {...a.metric}/>
      <Tiles tiles={a.tiles}/>
      <section className="an-section"><h3>全部指标 <em>All fields</em></h3><div className="an-all">{a.all.map(([zh, en, v]) => <div key={zh}><span>{zh}<em>{en}</em></span><b>{v}</b></div>)}</div></section>
      <Insights items={a.insights}/>
      <RefSection refs={refs}/>
      <Links graph={graph} node={node} onGo={onGo}/>
    </div>
    <AskBox graph={graph} node={node} onGo={onGo}/>
  </div>;
}
