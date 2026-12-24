"use client";

import * as React from "react";

// 3D 覆盖星云：用 Canvas 2D 手写透视投影渲染，不引入 WebGL 依赖。
// 视觉参照「神经中枢」式深空 HUD：中心发光核心 + 环绕球壳节点 + 弧形光带 + 星场粒子 + 缓慢自转。
// 数据全部来自覆盖图谱接口，不含任何装饰性假数据（星场只做背景质感）。

export type NebulaNodeInput = {
  key: string;
  label: string;
  kind: string;
  tested: boolean;
  inScope: boolean;
  fold?: boolean;
  count?: number;
  parentKey: string | null;
};

export type NebulaSceneNode = NebulaNodeInput & {
  pos: { x: number; y: number; z: number };
  radius: number;
  tier: number;
  center: boolean;
};

export type NebulaPalette = {
  core: string;
  coreHot: string;
  linkFrom: string;
  linkTo: string;
  label: string;
  star: string;
  untested: string;
  outOfScope: string;
  fold: string;
};

const TAU = Math.PI * 2;
const GOLDEN = Math.PI * (3 - Math.sqrt(5));
const FOCAL = 1500;

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace("#", "");
  const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
  const n = Number.parseInt(full, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function rgba(hex: string, alpha: number): string {
  const [r, g, b] = hexToRgb(hex);
  return `rgba(${r},${g},${b},${alpha})`;
}

/** 斐波那契球面采样：把 n 个节点均匀铺在压扁的球壳上，像轨道盘。 */
function shellPoint(i: number, n: number, radius: number, squashY = 0.62) {
  const y = 1 - (2 * (i + 0.5)) / Math.max(1, n);
  const r = Math.sqrt(Math.max(0, 1 - y * y));
  const theta = GOLDEN * i;
  return { x: Math.cos(theta) * r * radius, y: y * radius * squashY, z: Math.sin(theta) * r * radius };
}

/**
 * 可见节点 → 三层空间结构：
 * tier0 中心（子树最大的根）、tier1 轨道环（其余根 + 中心的直接子节点）、tier2 子星群。
 * 一级超过 10 个、二级超过 6 个时合成一个汇总节点，避免画面糊成一片。
 */
export function buildNebulaScene(nodes: NebulaNodeInput[]): NebulaSceneNode[] {
  if (nodes.length === 0) return [];
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const childrenOf = new Map<string, NebulaNodeInput[]>();
  const roots: NebulaNodeInput[] = [];
  for (const n of nodes) {
    if (n.parentKey && byKey.has(n.parentKey)) {
      const arr = childrenOf.get(n.parentKey);
      if (arr) arr.push(n);
      else childrenOf.set(n.parentKey, [n]);
    } else {
      roots.push(n);
    }
  }

  let center = nodes[0];
  let best = -1;
  for (const r of roots.length > 0 ? roots : nodes) {
    const size = (childrenOf.get(r.key)?.length ?? 0) + 1;
    if (size > best) {
      best = size;
      center = r;
    }
  }

  const scene: NebulaSceneNode[] = [
    { ...center, pos: { x: 0, y: 0, z: 0 }, radius: 34, tier: 0, center: true },
  ];

  /** 把一组子节点铺在「以父节点方向为轴」的环上；超出上限的合成一个汇总节点。 */
  const scatter = (
    parent: NebulaSceneNode,
    kidsIn: NebulaNodeInput[],
    limit: number,
    ringR: number,
    push: number,
    radiusOf: (k: NebulaNodeInput) => number,
    tier: number,
  ) => {
    if (kidsIn.length === 0) return;
    const kids = [...kidsIn].sort((a, b) => Number(b.tested) - Number(a.tested));
    const shown = kids.slice(0, limit);
    const rest = kids.slice(limit);

    const len = Math.hypot(parent.pos.x, parent.pos.y, parent.pos.z) || 1;
    const dir = { x: parent.pos.x / len, y: parent.pos.y / len, z: parent.pos.z / len };
    const helper = Math.abs(dir.y) > 0.9 ? { x: 1, y: 0, z: 0 } : { x: 0, y: 1, z: 0 };
    const u0 = {
      x: dir.y * helper.z - dir.z * helper.y,
      y: dir.z * helper.x - dir.x * helper.z,
      z: dir.x * helper.y - dir.y * helper.x,
    };
    const ul = Math.hypot(u0.x, u0.y, u0.z) || 1;
    const u = { x: u0.x / ul, y: u0.y / ul, z: u0.z / ul };
    const v = {
      x: dir.y * u.z - dir.z * u.y,
      y: dir.z * u.x - dir.x * u.z,
      z: dir.x * u.y - dir.y * u.x,
    };
    const base = {
      x: parent.pos.x + dir.x * push,
      y: parent.pos.y + dir.y * push,
      z: parent.pos.z + dir.z * push,
    };
    const place = (a: number) => ({
      x: base.x + u.x * Math.cos(a) * ringR + v.x * Math.sin(a) * ringR,
      y: base.y + u.y * Math.cos(a) * ringR + v.y * Math.sin(a) * ringR,
      z: base.z + u.z * Math.cos(a) * ringR + v.z * Math.sin(a) * ringR,
    });

    shown.forEach((k, i) => {
      scene.push({ ...k, parentKey: parent.key, pos: place(GOLDEN * i), radius: radiusOf(k), tier, center: false });
    });
    if (rest.length > 0) {
      scene.push({
        key: `nebula:rest${tier}:${parent.key}`,
        label: `还有 ${rest.length} 个`,
        kind: parent.kind,
        tested: false,
        inScope: false,
        fold: true,
        count: rest.length,
        parentKey: parent.key,
        pos: place(GOLDEN * shown.length),
        radius: radiusOf({ ...parent, fold: true }),
        tier,
        center: false,
      });
    }
  };

  // 一级：其余根 + 中心的直接子节点，铺在整个球壳上。
  const tier1: NebulaNodeInput[] = [];
  for (const r of roots) if (r.key !== center.key) tier1.push(r);
  for (const c of childrenOf.get(center.key) ?? []) tier1.push(c);
  tier1.sort((a, b) => Number(b.tested) - Number(a.tested));
  const MAX_TIER1 = 9;
  const shown1 = tier1.slice(0, MAX_TIER1);
  const rest1 = tier1.slice(MAX_TIER1);
  shown1.forEach((n, i) => {
    scene.push({
      ...n,
      parentKey: center.key,
      pos: shellPoint(i, shown1.length + (rest1.length > 0 ? 1 : 0), 440),
      radius: n.fold ? 18 : 30,
      tier: 1,
      center: false,
    });
  });
  if (rest1.length > 0) {
    scene.push({
      key: `nebula:rest1:${center.key}`,
      label: `还有 ${rest1.length} 个`,
      kind: center.kind,
      tested: false,
      inScope: false,
      fold: true,
      count: rest1.length,
      parentKey: center.key,
      pos: shellPoint(shown1.length, shown1.length + 1, 440),
      radius: 18,
      tier: 1,
      center: false,
    });
  }

  // 二级 / 三级：逐层向外铺开的子星群（先取快照，避免遍历到刚推入的节点）。
  const tier1Nodes = scene.filter((n) => n.tier === 1);
  for (const t1 of tier1Nodes) {
    scatter(t1, childrenOf.get(t1.key) ?? [], 8, 120, 36, (k) => (k.fold ? 9 : 12), 2);
  }
  const tier2Nodes = scene.filter((n) => n.tier === 2);
  for (const t2 of tier2Nodes) {
    scatter(t2, childrenOf.get(t2.key) ?? [], 5, 54, 16, () => 6, 3);
  }

  return scene;
}

type Projected = { node: NebulaSceneNode; sx: number; sy: number; z: number; k: number };

function projectPoint(
  pos: { x: number; y: number; z: number },
  rotY: number,
  rotX: number,
  zoom: number,
  w: number,
  h: number,
) {
  const cy = Math.cos(rotY);
  const sy = Math.sin(rotY);
  const x1 = pos.x * cy - pos.z * sy;
  const z1 = pos.x * sy + pos.z * cy;
  const cx = Math.cos(rotX);
  const sxr = Math.sin(rotX);
  const y1 = pos.y * cx - z1 * sxr;
  const z2 = pos.y * sxr + z1 * cx;
  const k = (zoom * FOCAL) / (FOCAL + z2);
  return { sx: w / 2 + x1 * k, sy: h / 2 + y1 * k, z: z2, k };
}

type Star = { x: number; y: number; z: number; phase: number };

function makeStars(): Star[] {
  const stars: Star[] = [];
  for (let i = 0; i < 240; i++) {
    stars.push({
      x: (Math.random() * 2 - 1) * 1250,
      y: (Math.random() * 2 - 1) * 780,
      z: (Math.random() * 2 - 1) * 950,
      phase: Math.random() * TAU,
    });
  }
  return stars;
}

export type NebulaCanvasProps = {
  nodes: NebulaNodeInput[];
  palette: NebulaPalette;
  kindHex: (kind: string) => string;
  selectedKey?: string | null;
  onPick: (node: NebulaSceneNode) => void;
  onHover?: (node: NebulaSceneNode | null, pos?: { x: number; y: number }) => void;
  autoRotate: boolean;
  zoomSignal: number;
  resetSignal: number;
};

export function NebulaCanvas({
  nodes,
  palette,
  kindHex,
  selectedKey,
  onPick,
  onHover,
  autoRotate,
  zoomSignal,
  resetSignal,
}: NebulaCanvasProps) {
  const hostRef = React.useRef<HTMLDivElement>(null);
  const canvasRef = React.useRef<HTMLCanvasElement>(null);
  const scene = React.useMemo(() => buildNebulaScene(nodes), [nodes]);
  const stars = React.useMemo(makeStars, []);

  const stateRef = React.useRef({
    rotY: 0.55,
    rotX: -0.2,
    zoom: 1,
    userZoomed: false,
    dragging: false,
    moved: 0,
    lastX: 0,
    lastY: 0,
    hoverKey: null as string | null,
    projected: [] as Projected[],
    width: 0,
    height: 0,
  });

  const sceneRef = React.useRef(scene);
  sceneRef.current = scene;
  const paletteRef = React.useRef(palette);
  paletteRef.current = palette;
  const autoRotateRef = React.useRef(autoRotate);
  autoRotateRef.current = autoRotate;
  const kindHexRef = React.useRef(kindHex);
  kindHexRef.current = kindHex;
  const selectedRef = React.useRef(selectedKey ?? null);
  selectedRef.current = selectedKey ?? null;

  React.useEffect(() => {
    if (resetSignal === 0) return;
    const s = stateRef.current;
    s.rotY = 0.55;
    s.rotX = -0.2;
    s.zoom = 1;
  }, [resetSignal]);

  // 数据到位后自动适配一次（用户手动缩放过就不再干预）。
  React.useEffect(() => {
    const s = stateRef.current;
    if (s.userZoomed || s.width === 0 || scene.length === 0) return;
    let maxR = 1;
    for (const n of scene) maxR = Math.max(maxR, Math.hypot(n.pos.x, n.pos.y, n.pos.z) + n.radius);
    s.zoom = Math.max(0.5, Math.min(1.3, Math.min(s.width, s.height) / (maxR * 1.9)));
  }, [scene]);

  // 适配视图：按场景包围球投影到视口。
  React.useEffect(() => {
    if (zoomSignal === 0) return;
    const s = stateRef.current;
    const list = sceneRef.current;
    if (list.length === 0 || s.width === 0) return;
    let maxR = 1;
    for (const n of list) maxR = Math.max(maxR, Math.hypot(n.pos.x, n.pos.y, n.pos.z) + n.radius);
    s.zoom = Math.max(0.5, Math.min(1.9, Math.min(s.width, s.height) / (maxR * 2.25)));
  }, [zoomSignal]);

  React.useEffect(() => {
    const host = hostRef.current;
    const canvas = canvasRef.current;
    if (!host || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const s = stateRef.current;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

    const resize = () => {
      const rect = host.getBoundingClientRect();
      s.width = rect.width;
      s.height = rect.height;
      canvas.width = Math.max(1, Math.floor(rect.width * dpr));
      canvas.height = Math.max(1, Math.floor(rect.height * dpr));
      canvas.style.width = `${rect.width}px`;
      canvas.style.height = `${rect.height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      // 未手动缩放时，按容器自适应：保证整团星云不贴边、标签不被裁。
      if (!s.userZoomed && s.width > 0) {
        let maxR = 1;
        for (const n of sceneRef.current) maxR = Math.max(maxR, Math.hypot(n.pos.x, n.pos.y, n.pos.z) + n.radius);
        s.zoom = Math.max(0.5, Math.min(1.3, Math.min(s.width, s.height) / (maxR * 1.9)));
      }
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(host);

    const pick = (clientX: number, clientY: number): Projected | null => {
      const rect = canvas.getBoundingClientRect();
      const x = clientX - rect.left;
      const y = clientY - rect.top;
      let bestHit: Projected | null = null;
      let bestDist = Number.POSITIVE_INFINITY;
      for (const item of s.projected) {
        if (item.node.center) continue;
        const r = Math.max(9, item.node.radius * item.k * 0.55 + 6);
        const d = Math.hypot(item.sx - x, item.sy - y);
        if (d <= r && d < bestDist) {
          bestDist = d;
          bestHit = item;
        }
      }
      return bestHit;
    };

    let raf = 0;

    const draw = (time: number) => {
      const w = s.width;
      const h = s.height;
      const p = paletteRef.current;
      const hex = kindHexRef.current;
      ctx.clearRect(0, 0, w, h);

      // 悬停或拖动时暂停自转，防止卡片和节点错位。
      if (!s.dragging && !s.hoverKey && autoRotateRef.current && !reduceMotion) s.rotY += 0.0019;

      const list = sceneRef.current;
      const projected: Projected[] = list.map((n) => ({
        node: n,
        ...projectPoint(n.pos, s.rotY, s.rotX, s.zoom, w, h),
      }));
      s.projected = projected;
      const center = projected.find((x) => x.node.center) ?? null;
      const cxs = center?.sx ?? w / 2;
      const cys = center?.sy ?? h / 2;

      // 星场
      for (const star of stars) {
        const pr = projectPoint({ x: star.x, y: star.y, z: star.z }, s.rotY * 0.45, s.rotX * 0.4, s.zoom, w, h);
        if (pr.sx < -20 || pr.sx > w + 20 || pr.sy < -20 || pr.sy > h + 20) continue;
        const tw = 0.28 + 0.3 * Math.sin(time / 1100 + star.phase);
        ctx.beginPath();
        ctx.fillStyle = rgba(p.star, Math.max(0.03, Math.min(0.5, tw * pr.k)));
        ctx.arc(pr.sx, pr.sy, Math.max(0.4, pr.k * 1.25), 0, TAU);
        ctx.fill();
      }

      const links = projected.filter((x) => !x.node.center);
      const posByKey = new Map(projected.map((x) => [x.node.key, x]));

      // 光带（先画线再画点，避免线压住节点）
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      links.forEach((item, index) => {
        const parent = item.node.tier === 1 ? { sx: cxs, sy: cys } : (posByKey.get(item.node.parentKey ?? "") ?? { sx: cxs, sy: cys });
        const tint = item.node.tested ? hex(item.node.kind) : p.untested;
        const grad = ctx.createLinearGradient(parent.sx, parent.sy, item.sx, item.sy);
        grad.addColorStop(0, rgba(p.linkFrom, 0.05));
        grad.addColorStop(0.5, rgba(p.linkTo, 0.32));
        grad.addColorStop(1, rgba(tint, item.node.tested ? 0.55 : 0.2));
        const mx = (parent.sx + item.sx) / 2;
        const my = (parent.sy + item.sy) / 2;
        const dx = item.sx - parent.sx;
        const dy = item.sy - parent.sy;
        const bend = item.node.tier === 1 ? 0.16 : 0.2;
        const cx = mx - dy * bend;
        const cy = my + dx * bend;
        ctx.beginPath();
        ctx.moveTo(parent.sx, parent.sy);
        ctx.quadraticCurveTo(cx, cy, item.sx, item.sy);
        ctx.strokeStyle = grad;
        ctx.lineWidth = item.node.tier === 1 ? 1.7 : 0.9;
        ctx.stroke();

        // 沿光带滑动的能量点：一级链路才有，营造数据流动感。
        if (item.node.tier === 1 && item.node.tested) {
          const t = (time / 2800 + index * 0.13) % 1;
          const it = 1 - t;
          const px = it * it * parent.sx + 2 * it * t * cx + t * t * item.sx;
          const py = it * it * parent.sy + 2 * it * t * cy + t * t * item.sy;
          const dot = ctx.createRadialGradient(px, py, 0, px, py, 7);
          dot.addColorStop(0, rgba("#ffffff", 0.9));
          dot.addColorStop(0.4, rgba(tint, 0.55));
          dot.addColorStop(1, rgba(tint, 0));
          ctx.fillStyle = dot;
          ctx.beginPath();
          ctx.arc(px, py, 7, 0, TAU);
          ctx.fill();
        }
      });
      ctx.restore();

      const drawNode = (item: Projected) => {
        const n = item.node;
        const tint = hex(n.kind);
        const hovered = s.hoverKey === n.key;
        const selected = selectedRef.current === n.key;
        const r = Math.max(3.4, n.radius * item.k * 0.55);
        const depthFade = 0.45 + 0.55 * Math.min(1, Math.max(0, (950 - item.z) / 1900));
        const dim = !n.tested;

        ctx.save();
        ctx.globalCompositeOperation = "lighter";
        const haloR = r * (hovered || selected ? 4.8 : 3.2);
        const halo = ctx.createRadialGradient(item.sx, item.sy, 0, item.sx, item.sy, haloR);
        halo.addColorStop(0, rgba(tint, (n.tested ? 0.5 : 0.16) * depthFade));
        halo.addColorStop(0.5, rgba(tint, (n.tested ? 0.16 : 0.06) * depthFade));
        halo.addColorStop(1, rgba(tint, 0));
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, haloR, 0, TAU);
        ctx.fill();
        ctx.restore();

        const body = ctx.createRadialGradient(item.sx - r * 0.3, item.sy - r * 0.35, r * 0.1, item.sx, item.sy, r);
        if (n.fold) {
          body.addColorStop(0, rgba(p.fold, 0.6));
          body.addColorStop(1, rgba(p.fold, 0.12));
        } else if (dim) {
          body.addColorStop(0, rgba(p.untested, 0.9));
          body.addColorStop(1, rgba(p.untested, 0.2));
        } else {
          body.addColorStop(0, rgba("#ffffff", 0.95));
          body.addColorStop(0.35, rgba(tint, 0.95));
          body.addColorStop(1, rgba(tint, 0.35));
        }
        ctx.fillStyle = body;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, r, 0, TAU);
        ctx.fill();

        ctx.beginPath();
        ctx.arc(item.sx, item.sy, r, 0, TAU);
        if (!n.inScope && !n.fold) {
          ctx.setLineDash([2, 2.4]);
          ctx.strokeStyle = rgba(p.outOfScope, 1);
        } else {
          ctx.strokeStyle = rgba(tint, n.tested ? 0.9 : 0.45);
        }
        ctx.lineWidth = selected || hovered ? 1.6 : 0.9;
        ctx.stroke();
        ctx.setLineDash([]);

        // 一级节点补两条子午线 + 一条纬线，贴近参考图的发光球团质感。
        if (n.tier === 1 && !n.fold) {
          ctx.save();
          ctx.strokeStyle = rgba(tint, n.tested ? 0.45 : 0.24);
          ctx.lineWidth = 0.75;
          const rr = r * 0.95;
          ctx.beginPath();
          ctx.ellipse(item.sx, item.sy, rr, rr, 0.6, 0, TAU);
          ctx.stroke();
          ctx.beginPath();
          ctx.ellipse(item.sx, item.sy, rr, rr, -0.5, 0, TAU);
          ctx.stroke();
          ctx.beginPath();
          ctx.ellipse(item.sx, item.sy, rr, rr * 0.32, 0, 0, TAU);
          ctx.stroke();
          ctx.restore();
        }

        if (selected || hovered) {
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, r + 5 + Math.sin(time / 260) * 1.4, 0, TAU);
          ctx.strokeStyle = rgba(tint, 0.75);
          ctx.lineWidth = 1;
          ctx.stroke();
        }

        const showLabel = n.tier === 1 || hovered || selected || (n.tier === 2 && item.k > 1.1);
        if (showLabel) {
          const fs = n.tier === 1 ? 11 : 9.5;
          ctx.font = `${fs}px ui-monospace, SFMono-Regular, "IBM Plex Mono", monospace`;
          const align = item.sx < w * 0.22 ? "left" : item.sx > w * 0.78 ? "right" : "center";
          ctx.textAlign = align;
          ctx.textBaseline = "middle";
          const tx = item.sx + (align === "left" ? r + 6 : align === "right" ? -r - 6 : 0);
          const ty = item.sy + (align === "center" ? r + 10 : 0);
          const text = n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label;
          const metrics = ctx.measureText(text);
          const padX = 4;
          const plateX = align === "center" ? tx - metrics.width / 2 : align === "right" ? tx - metrics.width : tx;
          ctx.fillStyle = "rgba(2,6,23,0.58)";
          ctx.beginPath();
          ctx.roundRect(plateX - padX, ty - fs / 2 - 2, metrics.width + padX * 2, fs + 4, 3);
          ctx.fill();
          ctx.fillStyle = rgba(p.label, n.tested ? 0.94 : 0.62);
          ctx.fillText(text, tx, ty);
        }
      };

      const sorted = [...links].sort((a, b) => b.z - a.z);
      const farNodes = sorted.filter((x) => x.z >= 0);
      const nearNodes = sorted.filter((x) => x.z < 0);
      for (const item of farNodes) drawNode(item);

      // 中心核心
      const pulse = 1 + Math.sin(time / 1500) * 0.06;
      ctx.save();
      ctx.globalCompositeOperation = "lighter";
      const outer = ctx.createRadialGradient(cxs, cys, 0, cxs, cys, 215 * pulse);
      outer.addColorStop(0, rgba(p.coreHot, 0.5));
      outer.addColorStop(0.28, rgba(p.coreHot, 0.2));
      outer.addColorStop(0.62, rgba(p.core, 0.11));
      outer.addColorStop(1, rgba(p.core, 0));
      ctx.fillStyle = outer;
      ctx.beginPath();
      ctx.arc(cxs, cys, 215 * pulse, 0, TAU);
      ctx.fill();

      for (let ring = 0; ring < 3; ring++) {
        const rr = 62 + ring * 26;
        const tilt = 0.34 + ring * 0.2;
        ctx.save();
        ctx.translate(cxs, cys);
        ctx.rotate(-0.22 + Math.sin(time / 2600 + ring) * 0.07);
        ctx.beginPath();
        ctx.ellipse(0, 0, rr, rr * tilt, time / (3400 + ring * 900), 0, TAU);
        ctx.strokeStyle = rgba(ring === 1 ? p.coreHot : p.core, 0.26 - ring * 0.05);
        ctx.lineWidth = 1.1;
        ctx.stroke();
        ctx.restore();
      }

      // 星芒：从核心向外的短射线，弱强度但能撑起「能量核心」的体积感。
      for (let ray = 0; ray < 16; ray++) {
        const angle = (ray / 16) * TAU + time / 9000;
        const len = (54 + (ray % 3) * 22) * pulse;
        const x1 = cxs + Math.cos(angle) * 26;
        const y1 = cys + Math.sin(angle) * 26;
        const x2 = cxs + Math.cos(angle) * len;
        const y2 = cys + Math.sin(angle) * len;
        const rayGrad = ctx.createLinearGradient(x1, y1, x2, y2);
        rayGrad.addColorStop(0, rgba(p.coreHot, 0.5));
        rayGrad.addColorStop(1, rgba(p.core, 0));
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.strokeStyle = rayGrad;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }

      const inner = ctx.createRadialGradient(cxs - 6, cys - 8, 2, cxs, cys, 46 * pulse);
      inner.addColorStop(0, "rgba(255,255,255,0.98)");
      inner.addColorStop(0.34, rgba(p.coreHot, 0.92));
      inner.addColorStop(0.72, rgba(p.core, 0.55));
      inner.addColorStop(1, rgba(p.core, 0));
      ctx.fillStyle = inner;
      ctx.beginPath();
      ctx.arc(cxs, cys, 46 * pulse, 0, TAU);
      ctx.fill();
      ctx.restore();

      const coreNode = list.find((n) => n.center);
      if (coreNode) {
        ctx.font = '11px ui-monospace, SFMono-Regular, "IBM Plex Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        const label = coreNode.label.length > 26 ? `${coreNode.label.slice(0, 25)}…` : coreNode.label;
        const labelMetrics = ctx.measureText(label);
        ctx.fillStyle = "rgba(2,6,23,0.66)";
        ctx.beginPath();
        ctx.roundRect(cxs - labelMetrics.width / 2 - 6, cys + 78 - 8, labelMetrics.width + 12, 16, 4);
        ctx.fill();
        ctx.fillStyle = rgba(p.label, 0.95);
        ctx.fillText(label, cxs, cys + 78);
      }

      for (const item of nearNodes) drawNode(item);

      raf = requestAnimationFrame(draw);
    };
    raf = requestAnimationFrame(draw);

    const onDown = (ev: PointerEvent) => {
      s.dragging = true;
      s.moved = 0;
      s.lastX = ev.clientX;
      s.lastY = ev.clientY;
      canvas.setPointerCapture(ev.pointerId);
      canvas.style.cursor = "grabbing";
    };
    const onMove = (ev: PointerEvent) => {
      if (s.dragging) {
        const dx = ev.clientX - s.lastX;
        const dy = ev.clientY - s.lastY;
        s.lastX = ev.clientX;
        s.lastY = ev.clientY;
        s.moved += Math.abs(dx) + Math.abs(dy);
        s.rotY += dx * 0.006;
        s.rotX = Math.max(-1.15, Math.min(1.15, s.rotX + dy * 0.004));
        return;
      }
      const hit = pick(ev.clientX, ev.clientY);
      canvas.style.cursor = hit ? "pointer" : "grab";
      const key = hit?.node.key ?? null;
      if (key !== s.hoverKey) {
        s.hoverKey = key;
        onHover?.(hit ? { ...hit.node } : null, hit ? { x: hit.sx, y: hit.sy } : undefined);
      }
    };
    const onUp = (ev: PointerEvent) => {
      const wasDrag = s.moved > 5;
      s.dragging = false;
      canvas.style.cursor = "grab";
      try {
        canvas.releasePointerCapture(ev.pointerId);
      } catch {
        /* 指针已释放 */
      }
      if (!wasDrag) {
        const hit = pick(ev.clientX, ev.clientY);
        if (hit) onPick({ ...hit.node });
      }
    };
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      s.userZoomed = true;
      s.zoom = Math.max(0.45, Math.min(2.6, s.zoom * (ev.deltaY > 0 ? 0.92 : 1.08)));
    };
    const onLeave = () => {
      s.hoverKey = null;
      onHover?.(null);
    };

    canvas.addEventListener("pointerdown", onDown);
    canvas.addEventListener("pointermove", onMove);
    canvas.addEventListener("pointerup", onUp);
    canvas.addEventListener("pointercancel", onUp);
    canvas.addEventListener("wheel", onWheel, { passive: false });
    canvas.addEventListener("pointerleave", onLeave);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      canvas.removeEventListener("pointerdown", onDown);
      canvas.removeEventListener("pointermove", onMove);
      canvas.removeEventListener("pointerup", onUp);
      canvas.removeEventListener("pointercancel", onUp);
      canvas.removeEventListener("wheel", onWheel);
      canvas.removeEventListener("pointerleave", onLeave);
    };
  }, [onHover, onPick, stars]);

  return (
    <div ref={hostRef} className="absolute inset-0">
      <canvas ref={canvasRef} className="block size-full cursor-grab touch-none select-none" />
    </div>
  );
}

export const NEBULA_DARK: NebulaPalette = {
  core: "#22d3ee",
  coreHot: "#fb923c",
  linkFrom: "#38bdf8",
  linkTo: "#22d3ee",
  label: "#dbeafe",
  star: "#cbd5e1",
  untested: "#64748b",
  outOfScope: "#475569",
  fold: "#94a3b8",
};
