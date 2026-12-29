import React, {useEffect, useRef} from 'react';
import {KINDS} from './coverage-graph';
import {T} from './theme';

const P = T.canvas;
const ADD = P.additive ? 'lighter' : 'source-over';

function hexRgb(hex) {
  const h = String(hex || '').replace('#', '');
  if (h.length !== 6) return '200,205,210';
  const n = parseInt(h, 16);
  return `${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`;
}
function rgba(hex, a) { return `rgba(${hexRgb(hex)},${a})`; }

// 预渲染径向精灵：替代每帧给每个节点/脉冲创建 createRadialGradient 的高开销。
function makeSprite(stops) {
  const c = document.createElement('canvas');
  c.width = c.height = 64;
  const g = c.getContext('2d');
  const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  for (const [o, col] of stops) grad.addColorStop(o, col);
  g.fillStyle = grad;
  g.beginPath(); g.arc(32, 32, 32, 0, 7); g.fill();
  return c;
}

// 背景神经网络（复刻自 neural-creator-dashboard）：节点/连接/标签全部来自真实覆盖图谱。
export function NetworkCanvas({graph, layout, live, reduced}) {
  const ref = useRef(null);
  useEffect(() => {
    const canvas = ref.current, ctx = canvas.getContext('2d');
    let raf, W = 0, H = 0, dpr = 1;
    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, graph.nodes.length > 120 ? 1.25 : 2);
      W = canvas.clientWidth; H = canvas.clientHeight;
      canvas.width = W * dpr; canvas.height = H * dpr;
    };
    resize();
    const ro = new ResizeObserver(resize); ro.observe(canvas);

    const depth = new Map([['core', 0]]), q = ['core'];
    while (q.length) {
      const id = q.shift();
      for (const l of graph.links) {
        const o = l.a === id ? l.b : l.b === id ? l.a : null;
        if (o && !depth.has(o)) { depth.set(o, depth.get(id) + 1); q.push(o); }
      }
    }
    const glowByKind = new Map(), coreByKind = new Map();
    const getGlow = color => {
      if (!glowByKind.has(color)) glowByKind.set(color, makeSprite([[0, rgba(color, 0.4)], [0.55, rgba(color, 0.12)], [1, rgba(color, 0)]]));
      return glowByKind.get(color);
    };
    const getCore = color => {
      if (!coreByKind.has(color)) coreByKind.set(color, makeSprite([[0, P.light], [0.45, color], [1, rgba(color, 0.67)]]));
      return coreByKind.get(color);
    };
    const nodes = graph.nodes.filter(n => n.kind !== 'core').map((n, i) => {
      const color = KINDS[n.kind].color;
      return {
        n, p: layout[n.id] || [0, 0], d: depth.get(n.id) ?? 4, seed: (i * 9301 + 49297) % 233280 / 233280,
        r: n.kind === 'folder' ? 3.2 : (n.ghost ? 2 : 2.2 + Math.min(n.deg, 14) * 0.22),
        glow: getGlow(color), core: getCore(color)
      };
    });
    const byId = new Map(nodes.map(x => [x.n.id, x]));
    const links = graph.links.filter(l => byId.has(l.a) && byId.has(l.b)).map((l, i) => ({l, A: byId.get(l.a), B: byId.get(l.b), seed: (i * 7919 % 997) / 997}));
    // 只给连接度最高的少量节点常驻标签，避免大图标签铺满画面。
    const labelSet = new Set(nodes.slice().sort((a, b) => (b.n.deg || 0) - (a.n.deg || 0)).slice(0, 14).map(x => x.n.id));
    // 大量覆盖边时抽样脉冲动画，保证流畅。
    const allPulse = links.filter(k => k.l.kind !== 'contain');
    const pulseStep = Math.max(1, Math.ceil(allPulse.length / 140));
    const pulseLinks = allPulse.filter((_, i) => i % pulseStep === 0);
    const pulseSprites = {
      both: makeSprite([[0, `rgba(${P.mutual},0.95)`], [1, `rgba(${P.mutual},0)`]]),
      bothIn: makeSprite([[0, `rgba(${P.mutualIn},0.95)`], [1, `rgba(${P.mutualIn},0)`]]),
      pulseOne: makeSprite([[0, `rgba(${P.pulseOne},0.95)`], [1, `rgba(${P.pulseOne},0)`]]),
    };
    const sparks = Array.from({length: 90}, (_, i) => ({a: i / 90 * Math.PI * 2 + Math.sin(i * 12.9) * 0.3, v: 0.35 + (i * 37 % 100) / 100, s: 1 + (i * 13 % 7) / 3}));

    const draw = now => {
      const L = live.current;
      const t = Math.max(0, (now - L.t0) / 1000);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      const cx = L.orb.x, cy = L.orb.y;
      const sc = (L.orb.s / 440) * Math.min(W * 0.37 / 380, H * 0.36 / 300) * (L.stage === 'hub' ? 1 : 0.55);
      const hover = L.hover;
      const hl = hover ? new Set(graph.nodes.filter(n => n.kind === hover).map(n => n.id)) : null;
      if (hl) {
        for (const l of graph.links) {
          if (hl.has(l.a) && l.kind !== 'contain') hl.add(l.b);
          if (hl.has(l.b) && l.kind !== 'contain') hl.add(l.a);
        }
      }
      const grow = reduced ? 1 : Math.min(1, Math.max(0, (t - 0.35) / 2.2));
      const prog = x => reduced ? 1 : Math.min(1, Math.max(0, (t - 0.4 - x.d * 0.32 - x.seed * 0.35) / 0.9));
      const pos = x => {
        const p = prog(x), e = 1 - Math.pow(1 - p, 3);
        const sway = reduced || L.paused ? 0 : Math.sin(t * 0.5 + x.seed * 6.28) * 3;
        return [cx + x.p[0] * sc * e + sway, cy + x.p[1] * sc * e + Math.cos(t * 0.4 + x.seed * 9) * (reduced || L.paused ? 0 : 2.5), p];
      };
      for (const x of nodes) x.s = pos(x);

      if (!reduced && t < 2.2) {
        const k = t / 2.2;
        ctx.globalCompositeOperation = ADD;
        for (const s of sparks) {
          const d = (40 + s.v * 420) * (1 - Math.pow(1 - k, 2.4)) * (L.orb.s / 440);
          const a = Math.max(0, 1 - k) * 0.9;
          const x = cx + Math.cos(s.a) * d, y = cy + Math.sin(s.a) * d;
          const g = ctx.createLinearGradient(cx + Math.cos(s.a) * d * 0.6, cy + Math.sin(s.a) * d * 0.6, x, y);
          g.addColorStop(0, `rgba(${P.spark[0]},0)`); g.addColorStop(1, `rgba(${P.spark[1]},${a})`);
          ctx.strokeStyle = g; ctx.lineWidth = s.s;
          ctx.beginPath(); ctx.moveTo(cx + Math.cos(s.a) * d * 0.6, cy + Math.sin(s.a) * d * 0.6); ctx.lineTo(x, y); ctx.stroke();
          ctx.fillStyle = `rgba(${P.spark[2]},${a})`; ctx.beginPath(); ctx.arc(x, y, s.s * 0.9, 0, 7); ctx.fill();
        }
        ctx.globalCompositeOperation = 'source-over';
      }

      // 连接线：按 颜色|透明度|线宽 合并成少量路径一次 stroke，显著减少 draw call。
      const batches = new Map();
      for (const k of links) {
        const [, , p1] = k.A.s, [, , p2] = k.B.s;
        const p = Math.min(p1, p2) * grow;
        if (p <= 0.02) continue;
        const on = !hl || (hl.has(k.l.a) && hl.has(k.l.b));
        const baseA = k.l.both ? 0.32 : k.l.kind === 'asset' ? 0.28 : 0.14;
        const a = Math.round(baseA * p * (on ? 1 : 0.25) * (hl && on ? 2.2 : 1) * 1000) / 1000;
        const width = k.l.both ? 0.6 + Math.min(k.l.w, 6) * 0.22 : 0.7;
        const rgb = k.l.both ? P.mutual : k.l.kind === 'asset' ? P.wiki : P.link;
        const key = rgb + '|' + a.toFixed(3) + '|' + width.toFixed(2);
        let b = batches.get(key);
        if (!b) { b = {rgb, a, width, items: []}; batches.set(key, b); }
        b.items.push(k);
      }
      for (const b of batches.values()) {
        ctx.strokeStyle = `rgba(${b.rgb},${b.a})`; ctx.lineWidth = b.width;
        ctx.beginPath();
        for (const k of b.items) {
          const [x1, y1] = k.A.s, [x2, y2] = k.B.s;
          ctx.moveTo(x1, y1);
          if (k.l.both) {
            const mx = (x1 + x2) / 2 + (y2 - y1) * 0.12, my = (y1 + y2) / 2 - (x2 - x1) * 0.12;
            ctx.quadraticCurveTo(mx, my, x2, y2);
          } else ctx.lineTo(x2, y2);
        }
        ctx.stroke();
      }

      if (!reduced && !L.paused && grow > 0.6) {
        ctx.globalCompositeOperation = ADD;
        for (const k of pulseLinks) {
          const on = !hl || (hl.has(k.l.a) && hl.has(k.l.b));
          const speed = k.l.both ? 0.16 : 0.12;
          const lanes = k.l.both ? [0, 1] : [0];
          for (const lane of lanes) {
            const u = ((t * speed + k.seed + lane * 0.5) % 1);
            const fwd = lane === 0 ? (k.l.s === k.l.a) : !(k.l.s === k.l.a);
            const [x1, y1] = fwd ? k.A.s : k.B.s, [x2, y2] = fwd ? k.B.s : k.A.s;
            let x = x1 + (x2 - x1) * u, y = y1 + (y2 - y1) * u;
            if (k.l.both) {
              const mx = (k.A.s[0] + k.B.s[0]) / 2 + (k.B.s[1] - k.A.s[1]) * 0.12;
              const my = (k.A.s[1] + k.B.s[1]) / 2 - (k.B.s[0] - k.A.s[0]) * 0.12;
              const uu = fwd ? u : 1 - u;
              x = (1 - uu) ** 2 * k.A.s[0] + 2 * (1 - uu) * uu * mx + uu * uu * k.B.s[0];
              y = (1 - uu) ** 2 * k.A.s[1] + 2 * (1 - uu) * uu * my + uu * uu * k.B.s[1];
            }
            const a = Math.sin(u * Math.PI) * (on ? 0.95 : 0.2);
            if (a <= 0.01) continue;
            const sprite = k.l.both ? (lane ? pulseSprites.bothIn : pulseSprites.both) : pulseSprites.pulseOne;
            ctx.globalAlpha = a;
            ctx.drawImage(sprite, x - 6, y - 6, 12, 12);
          }
        }
        ctx.globalAlpha = 1;
        ctx.globalCompositeOperation = 'source-over';
      }

      const hlBig = hl && hl.size > 28;
      for (const x of nodes) {
        const [px, py, p] = x.s;
        if (p <= 0) continue;
        const on = !hl || hl.has(x.n.id);
        const color = KINDS[x.n.kind].color;
        const a = p * (on ? 1 : 0.22);
        const r = x.r * (hl && on ? 1.35 : 1);
        ctx.globalAlpha = a;
        ctx.globalCompositeOperation = ADD;
        ctx.drawImage(x.glow, px - r * 5, py - r * 5, r * 10, r * 10);
        ctx.globalCompositeOperation = 'source-over';
        if (x.n.ghost || x.n.kind === 'ghost') {
          ctx.setLineDash([2, 2]); ctx.strokeStyle = color; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(px, py, r + 1, 0, 7); ctx.stroke(); ctx.setLineDash([]);
        } else {
          ctx.drawImage(x.core, px - r, py - r, r * 2, r * 2);
        }
        const labelOn = hl
          ? (on && x.n.kind !== 'folder' && (!hlBig || labelSet.has(x.n.id)))
          : labelSet.has(x.n.id);
        if (L.stage === 'hub' && p > 0.9 && labelOn) {
          ctx.globalAlpha = a * (hl ? 0.9 : 0.65);
          ctx.fillStyle = P.label; ctx.font = `${hl ? 11 : 10}px -apple-system, "PingFang SC", sans-serif`;
          ctx.fillText((x.n.short || x.n.title).slice(0, 16), px + r + 5, py + 3.5);
        }
        ctx.globalAlpha = 1;
      }
    };
    let warned = false;
    const frame = now => { raf = requestAnimationFrame(frame); try { draw(now); } catch (err) { if (!warned) { warned = true; console.error(err); } } };
    raf = requestAnimationFrame(frame);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); };
  }, [graph, layout, live, reduced]);
  return <canvas ref={ref} className="network-canvas" aria-hidden="true"/>;
}
