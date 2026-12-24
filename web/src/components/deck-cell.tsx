"use client";

import * as React from "react";

import { cn } from "@/lib/utils";
import { TONE_COLOR, type Tone } from "@/components/tone";

/**
 * 读数卡：磨砂玻璃底 + 指针跟随的光斑 / 边框提亮 / 轻微 3D 倾斜。
 *
 * 指针位置与倾斜角度全写进 CSS 变量，直接改元素样式，不触发 React 重渲染；
 * 倾斜上限 4°，指针移出后回到 0°，动画全部尊重 prefers-reduced-motion。
 */

const MAX_TILT = 4;

function useCardPointer() {
  const ref = React.useRef<HTMLDivElement | null>(null);
  const frame = React.useRef(0);

  const onPointerMove = React.useCallback((event: React.PointerEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el || frame.current) return;
    const { clientX, clientY } = event;
    frame.current = requestAnimationFrame(() => {
      frame.current = 0;
      const box = el.getBoundingClientRect();
      if (box.width === 0 || box.height === 0) return;
      const x = clientX - box.left;
      const y = clientY - box.top;
      const rx = (0.5 - y / box.height) * 2 * MAX_TILT;
      const ry = (x / box.width - 0.5) * 2 * MAX_TILT;
      el.style.setProperty("--mx", `${x}px`);
      el.style.setProperty("--my", `${y}px`);
      el.style.setProperty("--rx", `${rx.toFixed(2)}deg`);
      el.style.setProperty("--ry", `${ry.toFixed(2)}deg`);
    });
  }, []);

  const onPointerLeave = React.useCallback(() => {
    const el = ref.current;
    if (!el) return;
    if (frame.current) {
      cancelAnimationFrame(frame.current);
      frame.current = 0;
    }
    el.style.setProperty("--rx", "0deg");
    el.style.setProperty("--ry", "0deg");
  }, []);

  React.useEffect(() => () => {
    if (frame.current) cancelAnimationFrame(frame.current);
  }, []);

  return { ref, onPointerMove, onPointerLeave };
}

/** 读数卡栅格：每格一张独立卡片，之间留白。 */
export function DeckGrid({
  children,
  cols = 3,
  className,
}: {
  children: React.ReactNode;
  cols?: 2 | 3 | 4;
  className?: string;
}) {
  const colClass =
    cols === 2 ? "grid-cols-1 sm:grid-cols-2" : cols === 4 ? "grid-cols-2 xl:grid-cols-4" : "grid-cols-2 xl:grid-cols-3";
  return <div className={cn("deck-grid", colClass, className)}>{children}</div>;
}

/** 单张读数卡：标签 + 读数 + 附注；识别色由 tone 决定。 */
export function DeckCell({
  label,
  value,
  unit,
  hint,
  icon: Icon,
  tone = "primary",
  className,
}: {
  label: string;
  value: React.ReactNode;
  unit?: React.ReactNode;
  hint?: React.ReactNode;
  icon?: React.ElementType;
  tone?: Tone;
  className?: string;
}) {
  const color = TONE_COLOR[tone];
  const { ref, onPointerMove, onPointerLeave } = useCardPointer();

  return (
    <div
      ref={ref}
      className={cn("deck-cell px-4 py-3.5", className)}
      style={{ "--tone": color } as React.CSSProperties}
      onPointerMove={onPointerMove}
      onPointerLeave={onPointerLeave}
    >
      <span className="deck-cell-glow" aria-hidden />
      <span className="deck-cell-edge" aria-hidden />
      <span className="deck-cell-beam" aria-hidden>
        <i />
      </span>
      <div className="relative flex items-center justify-between gap-2">
        <span className="text-[13px] text-muted-foreground">{label}</span>
        {Icon && <Icon className="size-3.5 shrink-0" style={{ color }} />}
      </div>
      <div className="relative mt-2 flex items-baseline gap-1.5">
        <span className="readout font-semibold text-[26px] leading-none tracking-[-0.02em]">{value}</span>
        {unit && <span className="text-[12.5px] text-muted-foreground">{unit}</span>}
      </div>
      {hint && (
        <div className="relative mt-2 truncate text-[12.5px] text-muted-foreground">{hint}</div>
      )}
    </div>
  );
}

/** 读数格：与 DeckCell 同一套卡片外观，供总览条使用。 */
export function Gauge({
  label,
  value,
  unit,
  hint,
  icon: Icon,
  tone = "primary",
  className,
}: {
  label: string;
  value: React.ReactNode;
  unit?: React.ReactNode;
  hint?: React.ReactNode;
  icon?: React.ElementType;
  tone?: Tone;
  className?: string;
}) {
  const color = TONE_COLOR[tone];
  const { ref, onPointerMove, onPointerLeave } = useCardPointer();

  return (
    <div
      ref={ref}
      className={cn("deck-cell px-4 py-3.5", className)}
      style={{ "--tone": color } as React.CSSProperties}
      onPointerMove={onPointerMove}
      onPointerLeave={onPointerLeave}
    >
      <span className="deck-cell-glow" aria-hidden />
      <span className="deck-cell-edge" aria-hidden />
      <span className="deck-cell-beam" aria-hidden>
        <i />
      </span>
      <div className="relative flex items-center justify-between gap-2">
        <span className="text-[13px] text-muted-foreground">{label}</span>
        {Icon && <Icon className="size-3.5 shrink-0" style={{ color }} />}
      </div>
      <div className="relative mt-2 flex items-baseline gap-1.5">
        <span className="readout font-semibold text-[26px] leading-none tracking-[-0.02em]">{value}</span>
        {unit && <span className="text-[12.5px] text-muted-foreground">{unit}</span>}
      </div>
      {hint && (
        <div className="relative mt-2 flex items-center gap-2 truncate text-[12.5px] text-muted-foreground">
          {hint}
        </div>
      )}
    </div>
  );
}

/** 读数条：多张读数卡横向排布，每张独立成卡。 */
export function GaugeStrip({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("deck-grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6", className)}>{children}</div>;
}
