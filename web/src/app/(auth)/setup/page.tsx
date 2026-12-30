"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { AlertTriangle } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  // 远程（非本机）访问时，后端要求带上数据目录 setup.token 里的初始化令牌，
  // 防止首次密码被同网段的其他人抢先设置。本机回环访问可留空。
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // 查不到初始化状态时不能默认当成"未初始化"——那样会把初始化表单摆给一个
  // 其实已经设过密码的实例，用户照着填就会覆盖掉原密码。此时关闭入口。
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      // 后端在成功后写入 HttpOnly 会话 cookie，前端不再保存 token。
      await api.initPassword(password, setupToken.trim());
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="relative flex min-h-dvh items-center justify-center px-4 py-6 sm:px-6 lg:px-10">
      <div className="grid w-full max-w-5xl items-stretch gap-5 lg:grid-cols-[0.9fr_1.1fr]">
        {/* Left panel — 首次启动说明 */}
        <section className="glass-panel glass-edge animate-rise relative hidden overflow-hidden rounded-2xl lg:flex lg:flex-col lg:justify-between lg:p-10">
          <div aria-hidden className="pointer-events-none absolute -top-24 -left-24 size-[26rem]">
            <div className="absolute inset-0 rounded-full border border-primary/15" />
            <div className="absolute inset-[18%] rounded-full border border-primary/10" />
            <div className="absolute inset-[36%] rounded-full border border-primary/15" />
          </div>

          <div className="relative flex items-center gap-2">
            <span className="size-1.5 animate-pulse rounded-full bg-[var(--signal-warn)] shadow-[0_0_10px_rgb(251_191_36)]" />
            <span className="mono-label text-foreground/70">首次启动 · 未初始化</span>
          </div>

          <div className="relative space-y-6">
            <div className="flex items-center gap-4">
              <div className="relative shrink-0">
                <div aria-hidden className="absolute -inset-4 rounded-[26px] bg-primary/20 blur-2xl" />
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src="/logo.svg"
                  alt="Disposition"
                  width={64}
                  height={64}
                  className="relative size-16 rounded-[18px] shadow-[0_22px_55px_-18px_rgba(189,74,39,0.7)] ring-1 ring-black/10"
                />
              </div>
              <div className="min-w-0 space-y-1.5">
                <div className="tech font-medium text-[11px] uppercase tracking-[0.34em] text-foreground/80">
                  Disposition
                </div>
                <div className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
                  <span className="h-px w-5 bg-primary/60" />
                  <span className="tech uppercase tracking-[0.18em]">First-run Setup</span>
                </div>
              </div>
            </div>
            <h1 className="max-w-xs text-2xl font-semibold leading-tight tracking-tight">
              设置管理员密码
              <span className="mt-1 block text-primary">开启控制台</span>
            </h1>
            <p className="max-w-xs text-sm leading-relaxed text-muted-foreground">
              密码只保存在本机数据库中，登录态通过 HttpOnly cookie 维持。请使用足够长的随机密码。
            </p>
          </div>

          <ol className="relative grid gap-2 text-xs text-muted-foreground">
            {["设置管理员密码", "配置 LLM 提供商", "创建第一个任务"].map((step, i) => (
              <li
                key={step}
                className="flex items-center gap-3 rounded-lg border border-border/60 bg-background/20 px-3 py-2"
              >
                <span className="flex size-5 shrink-0 items-center justify-center rounded-md bg-primary/12 font-mono text-[12px] text-primary">
                  {i + 1}
                </span>
                {step}
              </li>
            ))}
          </ol>
        </section>

        {/* Right panel — 初始化表单 */}
        <section className="glass-panel glass-edge animate-rise relative overflow-hidden rounded-2xl p-6 [animation-delay:80ms] sm:p-8 lg:p-10">
          <div className="mb-8 space-y-2">
            <div className="flex items-center justify-between">
              <span className="mono-label">安全初始化</span>
              <span className="mono-label flex items-center gap-1.5 text-foreground/60">
                <span className="size-1.5 animate-pulse rounded-full bg-[var(--signal-warn)]" />
                awaiting credentials
              </span>
            </div>
            <h2 className="text-2xl font-semibold tracking-tight">
              {unavailable ? "无法确认初始化状态" : "初始化密码"}
            </h2>
            <p className="text-sm text-muted-foreground">
              {unavailable
                ? "后端或数据库暂时不可用。为避免覆盖实例上已有的密码，初始化入口已临时关闭——请恢复服务后重试。"
                : "首次使用 Disposition，请为账户设置一个登录密码（至少 8 位）"}
            </p>
          </div>

          {unavailable ? (
            <div className="flex flex-col gap-4">
              {error && (
                <p className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  {error}
                </p>
              )}
              <Button type="button" className="w-full" onClick={() => window.location.reload()}>
                重试
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-5">
              <div className="space-y-1.5">
                <Label htmlFor="password" className="mono-label">
                  新密码
                </Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="至少 8 位"
                  autoFocus
                  autoComplete="new-password"
                  className="h-9 bg-input/20 font-mono focus-visible:border-primary/60 focus-visible:ring-primary/25"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="confirm" className="mono-label">
                  确认密码
                </Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="再次输入密码"
                  autoComplete="new-password"
                  className="h-9 bg-input/20 font-mono focus-visible:border-primary/60 focus-visible:ring-primary/25"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="setup-token" className="mono-label">
                  初始化令牌（远程访问必填）
                </Label>
                <Input
                  id="setup-token"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  placeholder="数据目录 setup.token 文件内容；本机访问可留空"
                  autoComplete="off"
                  className="h-9 bg-input/20 font-mono text-[13px] focus-visible:border-primary/60 focus-visible:ring-primary/25"
                />
              </div>
              {error && (
                <p className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  {error}
                </p>
              )}
              <Button
                type="submit"
                size="lg"
                className="h-10 w-full font-medium shadow-[0_10px_30px_-14px_var(--primary)] transition-shadow hover:shadow-[0_14px_36px_-12px_var(--primary)]"
                disabled={loading || !password || !confirm}
              >
                {loading ? "保存中..." : "设置密码并登录"}
              </Button>
            </form>
          )}
        </section>
      </div>
    </div>
  );
}
