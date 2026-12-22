/**
 * 全局氛围背景：深海军蓝底 + 缓慢漂移的光斑 + 透视网格 + 地平线耀光。
 *
 * 纯 CSS 实现，无动画依赖、无 canvas；渲染在 body 首个子节点并沉到 -z-10，
 * 因为 html 承担底色、body 保持透明（见 globals.css 的 @layer base）。
 * 动效在 prefers-reduced-motion 下自动关闭。
 */
export function AmbientBackground() {
  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      {/* 主光斑：青色在左上，紫色在右中 */}
      <div
        className="animate-aura absolute -top-[26%] left-[4%] size-[46rem] rounded-full blur-[120px]"
        style={{ background: "radial-gradient(circle, var(--glow-1), transparent 68%)" }}
      />
      <div
        className="animate-aura absolute top-[14%] right-[-14%] size-[42rem] rounded-full blur-[130px] [animation-delay:-9s]"
        style={{ background: "radial-gradient(circle, var(--glow-2), transparent 70%)" }}
      />

      {/* 地平线耀光，让底部面板有“落在台面上”的感觉 */}
      <div
        className="absolute inset-x-0 bottom-0 h-[38vh]"
        style={{
          background: "linear-gradient(to top, color-mix(in oklch, var(--primary) 12%, transparent), transparent)",
        }}
      />

      {/* 透视网格：向上淡出，只在中上部可见 */}
      <div
        className="grid-veil animate-grid-drift absolute inset-0 opacity-70"
        style={{
          maskImage: "radial-gradient(ellipse 85% 62% at 50% 0%, black, transparent 78%)",
          WebkitMaskImage: "radial-gradient(ellipse 85% 62% at 50% 0%, black, transparent 78%)",
        }}
      />

      {/* 星点层：仅在「黑色星空」预设下可见（见 styles/presets/black-star.css）。 */}
      <div className="starfield absolute inset-0" />

      {/* 暗角，压住边缘保证内容对比度 */}
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse at 50% 0%, transparent 38%, color-mix(in oklch, var(--background) 72%, transparent) 100%)",
        }}
      />
    </div>
  );
}
