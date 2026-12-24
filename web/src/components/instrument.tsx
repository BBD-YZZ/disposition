import type { ReactNode } from "react";

import { TONE_COLOR, type Tone } from "@/components/tone";
import { cn } from "@/lib/utils";

/**
 * 页面排版原语：标题、分区、读数、索引栏、细条仪表。
 *
 * 只负责视觉与排版，不读取任何数据。
 * 语言取自纸张与仪表读数：大标题 + 一句说明 + 读数与证据；
 * 不再使用序号、全大写等宽小标签、发光分隔线和角标。
 * 颜色全部走 CSS 变量，跟随明暗主题。
 */

export type { Tone };

// 读数卡是交互组件（指针光斑 / 倾斜），实现放在客户端模块里。
export { DeckCell, DeckGrid, Gauge, GaugeStrip } from "@/components/deck-cell";

export function Signal({
  tone = "ok",
  label,
  pulse = false,
  className,
}: {
  tone?: Tone;
  label: ReactNode;
  pulse?: boolean;
  className?: string;
}) {
  const color = TONE_COLOR[tone];
  return (
    <span className={cn("inline-flex items-center gap-1.5", className)}>
      <span
        className={cn("size-1.5 shrink-0 rounded-full", pulse && "animate-pulse")}
        style={{ background: color }}
      />
      <span className="text-[13px]" style={{ color }}>
        {label}
      </span>
    </span>
  );
}

/** 页面抬头：标题 + 一句说明 + 右侧状态/操作，底部一条发丝线。 */
export function PageHeader({
  index: _index,
  channel: _channel,
  title,
  subtitle,
  meta,
  actions,
  className,
}: {
  index?: string;
  channel?: string;
  title: string;
  subtitle?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("relative", className)}>
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="font-semibold text-[22px] leading-tight tracking-[-0.02em]">{title}</h1>
          {subtitle && (
            <p className="mt-1.5 max-w-2xl text-[13px] text-muted-foreground leading-relaxed">{subtitle}</p>
          )}
        </div>
        {(meta || actions) && (
          <div className="flex flex-col items-start gap-2 sm:items-end">
            {meta && <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[13px]">{meta}</div>}
            {actions}
          </div>
        )}
      </div>
      <div className="mt-4 h-px bg-border" />
    </div>
  );
}

/** 分区标题：一行小标题 + 右侧备注，下面紧跟内容。 */
export function SectionBand({
  index: _index,
  label,
  note,
  className,
}: {
  index?: string;
  label: string;
  note?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 pt-2", className)}>
      <span className="font-semibold text-[13.5px] text-foreground">{label}</span>
      {note && <span className="text-[13px] text-muted-foreground">{note}</span>}
    </div>
  );
}

/** 区块标题：用于卡片或面板顶部，右侧放操作。 */
export function PanelHead({
  index: _index,
  title,
  hint,
  actions,
  className,
}: {
  index?: string;
  title: string;
  hint?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex items-start justify-between gap-3 border-border border-b pb-2.5", className)}>
      <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1">
        <span className="truncate font-semibold text-[13.5px] text-foreground">{title}</span>
        {hint && <span className="text-[13px] text-muted-foreground">{hint}</span>}
      </div>
      {actions && <div className="shrink-0">{actions}</div>}
    </div>
  );
}

/**
 * 无框区块：只用一条标题线分隔内容，不再画四周方框。
 * 页面主体优先用它，卡片只留给真正的独立单元（列表项、图表、表单）。
 */
export function Deck({
  index,
  title,
  hint,
  actions,
  children,
  className,
  bodyClassName,
  rule = false,
}: {
  index?: string;
  title?: string;
  hint?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  rule?: boolean;
}) {
  return (
    <section className={cn("flex min-h-0 flex-col", rule && "deck-rule pt-3", className)}>
      {title && <PanelHead index={index} title={title} hint={hint} actions={actions} className="mb-3" />}
      <div className={cn("min-h-0 flex-1", bodyClassName)}>{children}</div>
    </section>
  );
}

/** 左右主从：左侧索引栏 + 右侧工作区，用于配置与详情类页面。 */
export function Split({
  rail,
  children,
  className,
  railClassName,
}: {
  rail: ReactNode;
  children: ReactNode;
  className?: string;
  railClassName?: string;
}) {
  return (
    <div className={cn("grid min-h-0 gap-0 lg:grid-cols-[248px_minmax(0,1fr)]", className)}>
      <aside className={cn("min-w-0 lg:border-border lg:border-r lg:pr-4", railClassName)}>{rail}</aside>
      <div className="min-w-0 lg:pl-5">{children}</div>
    </div>
  );
}

/** 索引栏条目：选中项用底色和字重，不加竖线标记。 */
export function RailRow({
  title,
  meta,
  index: _index,
  active = false,
  tone,
  onClick,
  className,
  children,
}: {
  title: ReactNode;
  meta?: ReactNode;
  index?: string;
  active?: boolean;
  tone?: Tone;
  onClick?: () => void;
  className?: string;
  children?: ReactNode;
}) {
  const interactive = typeof onClick === "function";
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!interactive}
      title={typeof title === "string" ? title : undefined}
      className={cn(
        "group/rail relative flex w-full items-start gap-2.5 rounded-[var(--radius-sm)] px-2.5 py-2 text-left transition-colors",
        active ? "bg-foreground/[0.055]" : "hover:bg-foreground/[0.03]",
        !interactive && "cursor-default",
        className,
      )}
    >
      <span className="min-w-0 flex-1">
        <span
          className={cn(
            "flex items-center gap-1.5 truncate text-[13.5px]",
            active ? "font-medium text-foreground" : "text-foreground/85",
          )}
        >
          {tone && <span className="size-1.5 shrink-0 rounded-full" style={{ background: TONE_COLOR[tone] }} />}
          {title}
        </span>
        {meta && <span className="mt-0.5 flex items-center gap-2 text-[13px] text-muted-foreground">{meta}</span>}
      </span>
      {children}
    </button>
  );
}

/** 工具栏：页面内的筛选/搜索/批量操作行，底部一条发丝线。 */
export function Toolbar({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-2 border-border border-b pb-3", className)}>{children}</div>
  );
}

/** 细条仪表：0–100 的百分比条。 */
export function Meter({ value, tone = "primary", className }: { value: number; tone?: Tone; className?: string }) {
  const color = TONE_COLOR[tone];
  const pct = Math.max(0, Math.min(100, Math.round(value)));
  return (
    <div className={cn("relative h-1.5 w-full overflow-hidden rounded-full bg-foreground/10", className)}>
      <div
        className="h-full rounded-full transition-[width] duration-500"
        style={{ width: `${pct}%`, background: color }}
      />
    </div>
  );
}
