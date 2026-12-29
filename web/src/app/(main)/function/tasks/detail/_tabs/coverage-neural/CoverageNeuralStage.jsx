import React, {useCallback, useMemo, useState} from 'react';
import {Home} from './Home';
import {buildGraph, forceLayout, stats} from './coverage-graph';
import {Icon} from './icons';
import './neural.css';

// 覆盖图谱神经舞台：1:1 复刻 neural-creator-dashboard 的首页场景，
// 把任务的真实 /coverage-graph 数据接入光球 / 水母 / 触须 / 分析栏。
export function CoverageNeuralStage({data, taskId, title, subtitle, loading, onRefresh}) {
  // 覆盖图谱的视觉核心是持续动效（光球视频、水母漂浮、粒子与触须脉冲）；
  // 即使系统开启“减少动态效果”也保持动画，需要静止时用界面上的暂停按钮。
  const reduced = false;
  const [focus, setFocus] = useState({mod: null, sel: null});
  const [aboutOpen, setAboutOpen] = useState(false);
  const graph = useMemo(() => buildGraph(data || {nodes: [], edges: []}, {title: title || '资产覆盖空间', subtitle: subtitle || '', taskId}), [data, title, subtitle, taskId]);
  const layout = useMemo(() => forceLayout(graph), [graph]);
  const s = useMemo(() => stats(graph), [graph]);
  const closeAbout = useCallback(() => setAboutOpen(false), []);

  return <div className="neural coverage-neural">
    <Home graph={graph} layout={layout} focus={focus} setFocus={setFocus} reduced={reduced} onRefresh={onRefresh} onAbout={() => setAboutOpen(true)}/>
    {loading && <div className="cn-loading">正在同步资产覆盖图谱…</div>}
    {!loading && (data?.nodes?.length ?? 0) === 0 && <div className="cn-loading">暂无范围内资产（先锚定任务范围）</div>}
    {aboutOpen && <div className="veil" onClick={closeAbout}>
      <section className="modal glass" role="dialog" aria-modal="true" aria-label="关于覆盖图谱" onClick={e => e.stopPropagation()}>
        <header><h2>关于覆盖图谱 <em>About the data</em></h2><button className="icon-btn" onClick={closeAbout} aria-label="关闭弹窗"><Icon name="close" size={16}/></button></header>
        <div className="about">
          <p>数据来源 <em>Source</em>：当前任务覆盖图谱接口 <code>/api/tasks/{taskId}/coverage-graph</code>，全部节点与覆盖关系来自真实资产记录，不含虚构内容。</p>
          <hr/>
          <p>当前：{s.content} 个资产节点 · {s.links} 条覆盖关系 · 范围内 {s.inScope} 个 · 已测 {s.tested} 个 · 未测 {s.untested} 个 · 覆盖率 {s.coverage}%。</p>
          <p className="quiet">界面视觉复刻自 neural-creator-dashboard（PolyForm Noncommercial 1.0.0，Copyright (c) 2026 luoluo-121 and neural-creator-dashboard contributors），仅用于非商业场景；已替换为 Disposition 真实覆盖数据。</p>
        </div>
      </section>
    </div>}
  </div>;
}
