// 跨平台静态导出构建入口：设置 NEXT_EXPORT=1 后调用 next build --webpack。
// 避免 package.json 里的 POSIX 内联环境变量写法在 Windows cmd/PowerShell 下失效。
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const nextBin = path.join(webDir, "node_modules", "next", "dist", "bin", "next");

const result = spawnSync(process.execPath, [nextBin, "build", "--webpack"], {
  cwd: webDir,
  stdio: "inherit",
  env: { ...process.env, NEXT_EXPORT: "1" },
});

if (result.error) {
  console.error(result.error.message);
  process.exit(1);
}
process.exit(result.status ?? 1);
