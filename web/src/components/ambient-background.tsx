/**
 * 全局背景：一张纸。
 *
 * 浅色是温白纸面，深色是石墨纸面；只加一层极淡的顶光与底部压暗，
 * 保证正文对比度，不再有网格、光斑、扫描带和地平线。
 * 星点层只在「黑色星空」预设下可见（见 styles/presets/black-star.css）。
 */
export function AmbientBackground() {
  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      <div
        className="absolute inset-0"
        style={{
          background:
            "linear-gradient(to bottom, color-mix(in srgb, var(--foreground) 2%, transparent), transparent 22%, transparent 82%, color-mix(in srgb, var(--foreground) 3%, transparent))",
        }}
      />
      <div className="starfield absolute inset-0" />
    </div>
  );
}
