"use client";

import * as React from "react";

import { IGNITION_EVENT, type IgnitionDetail } from "@/lib/ignition";

interface Burst {
  id: number;
  text: string;
  subtitle: string;
}

const DURATION = 1500;

// 点火仪式全屏层：中心大字 + 冲击环 + 满屏飞散粒子 + 扫描线，约 1.5s 后整体消失。
export function IgnitionOverlay() {
  const [burst, setBurst] = React.useState<Burst | null>(null);
  const canvasRef = React.useRef<HTMLCanvasElement | null>(null);

  React.useEffect(() => {
    const onFire = (event: Event) => {
      const detail = (event as CustomEvent<IgnitionDetail>).detail ?? {};
      setBurst({
        id: Date.now(),
        text: (detail.text || "收到目标").trim(),
        subtitle: (detail.subtitle || "TARGET ACQUIRED · 任务已下发").trim(),
      });
    };
    window.addEventListener(IGNITION_EVENT, onFire);
    return () => window.removeEventListener(IGNITION_EVENT, onFire);
  }, []);

  React.useEffect(() => {
    if (!burst) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = window.innerWidth;
    const h = window.innerHeight;
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cx = w / 2;
    const cy = h / 2;
    type Part = { a: number; v: number; len: number; hue: number; w: number };
    const parts: Part[] = Array.from({ length: 300 }, () => ({
      a: Math.random() * Math.PI * 2,
      v: 200 + Math.random() * 1100,
      len: 14 + Math.random() * 46,
      hue: Math.random() < 0.72 ? 190 + Math.random() * 20 : 28 + Math.random() * 14,
      w: 0.8 + Math.random() * 1.8,
    }));
    const rings = [0, 0.14, 0.28];

    const t0 = performance.now();
    let frame = 0;

    const paint = (now: number) => {
      const elapsed = now - t0;
      const t = Math.min(1, elapsed / DURATION);
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = "lighter";

      // 冲击环：三圈依次扩散
      for (const delay of rings) {
        const rt = (t - delay) / (1 - delay);
        if (rt <= 0 || rt >= 1) continue;
        const radius = 30 + rt * Math.min(w, h) * 0.62;
        ctx.beginPath();
        ctx.arc(cx, cy, radius, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(125,211,252,${(1 - rt) * 0.55})`;
        ctx.lineWidth = (1 - rt) * 4 + 0.6;
        ctx.stroke();
      }

      // 飞散粒子（带拖尾的短线）
      for (const p of parts) {
        const ease = 1 - Math.pow(1 - t, 2.4);
        const dist = p.v * ease * 0.62;
        const x = cx + Math.cos(p.a) * dist;
        const y = cy + Math.sin(p.a) * dist * 0.72;
        const len = p.len * (0.35 + ease);
        const tx = x - Math.cos(p.a) * len;
        const ty = y - Math.sin(p.a) * len * 0.72;
        const alpha = Math.max(0, 1 - ease) * 0.85;
        const grad = ctx.createLinearGradient(x, y, tx, ty);
        if (p.hue > 100) {
          grad.addColorStop(0, `hsla(${p.hue},95%,72%,${alpha})`);
          grad.addColorStop(1, `hsla(${p.hue},95%,60%,0)`);
        } else {
          grad.addColorStop(0, `hsla(${p.hue},100%,66%,${alpha})`);
          grad.addColorStop(1, `hsla(${p.hue},100%,55%,0)`);
        }
        ctx.beginPath();
        ctx.strokeStyle = grad;
        ctx.lineWidth = p.w;
        ctx.moveTo(tx, ty);
        ctx.lineTo(x, y);
        ctx.stroke();
      }

      // 中心闪光
      const flash = Math.max(0, 1 - t * 3.2);
      if (flash > 0) {
        const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, 260);
        g.addColorStop(0, `rgba(255,247,237,${flash * 0.9})`);
        g.addColorStop(0.32, `rgba(251,146,60,${flash * 0.42})`);
        g.addColorStop(1, "rgba(56,189,248,0)");
        ctx.fillStyle = g;
        ctx.fillRect(cx - 280, cy - 280, 560, 560);
      }

      ctx.globalCompositeOperation = "source-over";
      if (t < 1) frame = requestAnimationFrame(paint);
    };

    frame = requestAnimationFrame(paint);
    const timer = window.setTimeout(() => setBurst(null), DURATION + 140);
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    };
  }, [burst]);

  if (!burst) return null;

  return (
    <div
      key={burst.id}
      aria-hidden
      className="pointer-events-none fixed inset-0 z-[200] overflow-hidden"
    >
      <style>{`
        @keyframes dsp-ignite-title {
          0% { opacity: 0; transform: translate(-50%, -50%) scale(0.72); filter: blur(14px); letter-spacing: 0.62em; }
          18% { opacity: 1; transform: translate(-50%, -50%) scale(1.04); filter: blur(0); letter-spacing: 0.3em; }
          30% { transform: translate(-50%, -50%) scale(1); letter-spacing: 0.24em; }
          72% { opacity: 1; }
          100% { opacity: 0; transform: translate(-50%, -50%) scale(1.12); filter: blur(6px); letter-spacing: 0.34em; }
        }
        @keyframes dsp-ignite-sub {
          0%, 22% { opacity: 0; transform: translate(-50%, 0); }
          38% { opacity: 0.85; transform: translate(-50%, 0); }
          100% { opacity: 0; transform: translate(-50%, 8px); }
        }
        @keyframes dsp-ignite-scan {
          0% { opacity: 0; transform: translateY(-12vh); }
          12% { opacity: 0.55; }
          100% { opacity: 0; transform: translateY(112vh); }
        }
        @keyframes dsp-ignite-vignette {
          0% { opacity: 0; }
          16% { opacity: 0.9; }
          100% { opacity: 0; }
        }
        .dsp-ignite-title {
          position: absolute; left: 50%; top: 46%;
          font-family: var(--font-sans, system-ui);
          font-size: clamp(46px, 7.4vw, 118px);
          font-weight: 800;
          color: #f8fafc;
          text-shadow: 0 0 28px rgba(56,189,248,0.85), 0 0 90px rgba(34,211,238,0.5), 0 2px 0 rgba(251,146,60,0.35);
          animation: dsp-ignite-title ${DURATION}ms cubic-bezier(0.16, 0.84, 0.3, 1) both;
          white-space: nowrap;
        }
        .dsp-ignite-sub {
          position: absolute; left: 50%; top: 58%;
          transform: translate(-50%, 0);
          font-family: ui-monospace, Consolas, monospace;
          font-size: clamp(11px, 1.05vw, 14px);
          letter-spacing: 0.42em;
          color: #7dd3fc;
          text-transform: uppercase;
          animation: dsp-ignite-sub ${DURATION}ms ease-out both;
          white-space: nowrap;
        }
        .dsp-ignite-scan {
          position: absolute; left: 0; right: 0; top: 0; height: 34vh;
          background: linear-gradient(180deg, rgba(56,189,248,0) 0%, rgba(56,189,248,0.16) 55%, rgba(226,232,240,0.42) 92%, rgba(56,189,248,0) 100%);
          mix-blend-mode: screen;
          animation: dsp-ignite-scan ${DURATION}ms cubic-bezier(0.3, 0.6, 0.4, 1) both;
        }
        .dsp-ignite-vignette {
          position: absolute; inset: 0;
          background: radial-gradient(circle at 50% 46%, rgba(2,6,23,0) 32%, rgba(2,6,23,0.72) 100%);
          animation: dsp-ignite-vignette ${DURATION}ms ease-out both;
        }
      `}</style>
      <div className="dsp-ignite-vignette" />
      <div className="dsp-ignite-scan" />
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />
      <div className="dsp-ignite-title">{burst.text}</div>
      <div className="dsp-ignite-sub">{burst.subtitle}</div>
    </div>
  );
}
