"use client";

import { useEffect, useRef, useState } from "react";

import { useRouter } from "next/navigation";

import { AlertTriangle, Lock, Server, ShieldCheck, Tag } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";

const termsVersion = "v1.2";
const acceptedTermsKey = "disposition_login_terms_version";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("disposition");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [termsOpen, setTermsOpen] = useState(false);
  const [readToEnd, setReadToEnd] = useState(false);
  const [version, setVersion] = useState("");
  const termsBodyRef = useRef<HTMLDivElement>(null);

  // 滚动到条款底部（含无需滚动即可完整展示的情况）方可点击「同意」。
  function handleTermsScroll() {
    const el = termsBodyRef.current;
    if (!el) return;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 8) setReadToEnd(true);
  }

  useEffect(() => {
    if (!termsOpen) return;
    // 打开时重置，并处理内容本就不足一屏、无法触发滚动的场景。
    setReadToEnd(false);
    const el = termsBodyRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 8) setReadToEnd(true);
  }, [termsOpen]);

  useEffect(() => {
    // 已登录直接进主界面（静态导出下无 middleware 代劳这层跳转）。
    // 只读不含凭据的标记 cookie，真正的 JWT 在 HttpOnly cookie 里，脚本读不到。
    if (auth.isLoggedIn()) {
      window.location.replace("/function/tasks");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) {
          router.replace("/setup");
          return;
        }
        setAgreed(getLocalStorageValue(acceptedTermsKey) === termsVersion);
      })
      .catch(() => setError("无法连接到后端服务"))
      .finally(() => setChecking(false));

    // 版本号仅用于品牌面板的状态展示，取不到就留空。
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, [router]);

  function updateTermsAgreement(accepted: boolean) {
    setAgreed(accepted);
    setLocalStorageValue(acceptedTermsKey, accepted ? termsVersion : "");
    if (accepted) setError("");
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed) {
      setError("请先阅读并确认《使用须知》");
      return;
    }
    setLoading(true);
    setError("");
    try {
      // 成功后后端已写入 HttpOnly cookie，前端不再接触 token。
      await api.login(username.trim(), password);
      window.location.replace("/function/tasks");
    } catch (err) {
      // 后端的 401/429 文案（密码错误、失败次数过多）比前端硬编码更准确。
      setError(err instanceof Error && err.message ? err.message : "用户名或密码错误");
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <div role="status" className="flex min-h-dvh items-center justify-center gap-3 text-muted-foreground">
        <span className="size-1.5 animate-pulse rounded-full bg-primary shadow-[0_0_10px_var(--primary)]" />
        <span className="mono-label">initializing control deck…</span>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-dvh items-center justify-center px-4 py-6 sm:px-6 lg:px-10">
      <div className="grid w-full max-w-6xl items-stretch gap-5 lg:grid-cols-[1.08fr_0.92fr]">
        {/* Left panel — 品牌与控制台状态（大屏才显示） */}
        <section className="glass-panel glass-edge animate-rise relative hidden overflow-hidden rounded-2xl lg:flex lg:flex-col lg:justify-between lg:p-10">
          {/* 扫描雷达 */}
          <div aria-hidden className="pointer-events-none absolute -top-28 -right-28 size-[32rem]">
            <div className="absolute inset-0 rounded-full border border-primary/15" />
            <div className="absolute inset-[13%] rounded-full border border-primary/12" />
            <div className="absolute inset-[26%] rounded-full border border-primary/10" />
            <div className="absolute inset-[39%] rounded-full border border-primary/15" />
            <div
              className="animate-radar absolute inset-0 rounded-full"
              style={{
                background: "conic-gradient(from 0deg, transparent 0deg, var(--glow-1) 30deg, transparent 62deg)",
              }}
            />
            <div className="absolute top-1/2 left-1/2 size-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-primary shadow-[0_0_14px_var(--primary)]" />
          </div>

          <div className="relative flex items-center gap-2">
            <span className="size-1.5 animate-pulse rounded-full bg-emerald-400 shadow-[0_0_10px_rgb(52_211_153)]" />
            <span className="mono-label text-foreground/70">disposition · control deck</span>
          </div>

          <div className="relative space-y-6">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/logo.png"
              alt="Disposition"
              width={56}
              height={56}
              className="size-14 object-contain drop-shadow-[0_0_18px_rgba(63,232,255,0.35)]"
            />
            <div className="space-y-3">
              <h1 className="max-w-sm text-3xl font-semibold leading-tight tracking-tight">
                自主渗透测试
                <span className="glow-text block text-primary">指挥台</span>
              </h1>
              <p className="max-w-sm text-sm leading-relaxed text-muted-foreground">
                Agent 编排、资产测绘、流量取证与发现闭环，收敛在同一个控制台内。
              </p>
            </div>
          </div>

          <dl className="relative grid gap-2 text-xs">
            {[
              { icon: Server, label: "control plane", value: "online" },
              { icon: Lock, label: "session", value: "http-only cookie" },
              { icon: Tag, label: "build", value: version ? `v${version}` : "unknown" },
            ].map(({ icon: Icon, label, value }) => (
              <div
                key={label}
                className="flex items-center justify-between gap-4 rounded-lg border border-border/60 bg-background/20 px-3 py-2"
              >
                <dt className="flex items-center gap-2 text-muted-foreground">
                  <Icon className="size-3.5" />
                  <span className="mono-label">{label}</span>
                </dt>
                <dd className="font-mono text-[11px] text-foreground/80">{value}</dd>
              </div>
            ))}
          </dl>
        </section>

        {/* Right panel — 登录卡 */}
        <section className="glass-panel glass-edge animate-rise relative overflow-hidden rounded-2xl p-6 [animation-delay:80ms] sm:p-8 lg:p-10">
          {/* 小屏品牌行 */}
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/logo.png"
              alt="Disposition"
              width={32}
              height={32}
              className="size-8 object-contain"
            />
            <span className="font-semibold tracking-tight">Disposition</span>
          </div>

          <div className="mb-8 space-y-2">
            <div className="flex items-center justify-between">
              <span className="mono-label">secure access</span>
              <span className="mono-label flex items-center gap-1.5 text-foreground/60">
                <span className="size-1.5 animate-pulse rounded-full bg-emerald-400" />
                node ready
              </span>
            </div>
            <h2 className="text-2xl font-semibold tracking-tight">登录</h2>
            <p className="text-sm text-muted-foreground">欢迎回来，请输入密码以继续使用 Disposition</p>
          </div>

          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <div className="space-y-1.5">
              <Label htmlFor="username" className="mono-label">
                账户
              </Label>
              <Input
                id="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="账户名，默认 disposition"
                autoComplete="username"
                className="h-9 border-border/60 bg-input/20 font-mono text-sm tracking-wide focus-visible:border-primary/60 focus-visible:ring-primary/25"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="password" className="mono-label">
                密码
              </Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入密码"
                autoFocus
                autoComplete="current-password"
                className="h-9 bg-input/20 font-mono tracking-[0.2em] focus-visible:border-primary/60 focus-visible:ring-primary/25"
              />
            </div>
            <div className="flex items-start gap-2">
              <Checkbox
                id="agree-terms"
                checked={agreed}
                onCheckedChange={(value) => updateTermsAgreement(value === true)}
                className="mt-0.5"
              />
              <Label htmlFor="agree-terms" className="text-sm font-normal leading-relaxed text-muted-foreground">
                我已阅读并确认
                <button
                  type="button"
                  onClick={() => setTermsOpen(true)}
                  className="mx-0.5 font-medium text-primary underline-offset-4 hover:underline"
                >
                  《使用须知》
                </button>
              </Label>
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
              disabled={loading || !password || !agreed}
            >
              {loading ? "登录中..." : "登录"}
            </Button>
          </form>

          <div className="mt-8 flex items-center justify-between border-t border-border/50 pt-4">
            <span className="mono-label">agpl-3.0</span>
            <span className="mono-label">authorized testing only</span>
          </div>
        </section>
      </div>

      <Dialog open={termsOpen} onOpenChange={setTermsOpen}>
        <DialogContent className="gap-0 p-0 sm:max-w-2xl">
          <DialogHeader className="flex-row items-center gap-3 border-b px-6 py-4">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <ShieldCheck className="size-5" />
            </div>
            <div className="space-y-0.5">
              <DialogTitle className="text-base">Disposition 使用须知</DialogTitle>
              <p className="text-xs text-muted-foreground">
                版本 {termsVersion} · 更新日期 2026-11-12 · 请在登录前完整阅读以下内容
              </p>
            </div>
          </DialogHeader>

          <div
            ref={termsBodyRef}
            onScroll={handleTermsScroll}
            className="max-h-[60vh] space-y-5 overflow-y-auto px-6 py-5 text-sm leading-relaxed text-muted-foreground"
          >
            <p className="rounded-lg border bg-muted/40 p-3 text-foreground/80">
              本须知说明 Disposition（仓库名
              disposition）的项目来源、授权测试边界和部署注意事项，不替代仓库内适用于具体文件的许可证，也不授予您访问或测试任何目标的权限。请在部署和使用前阅读相关项目文档。
              <span className="font-medium text-foreground">
                {" "}
                登录确认仅表示您已阅读本须知；每次测试仍须取得目标所有者的明确授权，并遵守约定范围。
              </span>
            </p>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  1
                </span>
                第一条 · 许可证
              </h4>
              <p className="pl-7">
                Disposition 以 GNU Affero General Public License v3.0（AGPL-3.0）为主要许可分发。仓库根目录的
                LICENSE、web/LICENSE 及各文件附带的许可声明可能不同；请依据对应文件和 NOTICE.md
                核实适用条款。本须知不改变这些许可证。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  2
                </span>
                第二条 · 测试授权与范围
              </h4>
              <p className="pl-7">
                仅对您拥有或已获得目标所有者明确授权的资产开展测试。开始前应确认授权主体、目标清单、允许的测试方法、时间窗口和影响限制；授权范围外的域名、地址、账户、云服务及第三方依赖不因此获得授权。发现新的资产或系统时，应先确认其是否在范围内。
              </p>
            </section>

            <section className="space-y-2">
              <h4 className="flex items-center gap-2 font-medium text-destructive">
                <span className="flex size-5 items-center justify-center rounded-md bg-destructive/10 text-xs font-semibold text-destructive">
                  3
                </span>
                <AlertTriangle className="size-4" />
                第三条 · 操作影响与限制
              </h4>
              <ul className="ml-7 list-decimal space-y-1.5 rounded-lg border border-destructive/20 bg-destructive/5 p-3 pl-8 text-foreground/80 marker:text-destructive/70">
                <li>
                  扫描、浏览器操作和命令可能产生网络流量、改变目标状态、触发告警或影响服务可用性；应先确认测试窗口、速率和停止条件；
                </li>
                <li>主动扫描、利用验证及可能造成破坏或服务中断的操作，只能在明确授权且约定允许的范围内执行；</li>
                <li>系统中的审批、拦截和安全设置不能替代目标授权，也不能扩大授权范围；</li>
                <li>不得将系统用于超出授权范围的访问、数据获取、持久化、拒绝服务或其他违法活动。</li>
              </ul>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  4
                </span>
                第四条 · 数据处理
              </h4>
              <p className="pl-7">
                任务、资产、发现、流量记录、日志和导出文件可能含有凭据、个人信息或其他敏感数据。默认 Docker
                部署将数据保存在本机的 PostgreSQL 卷及项目数据目录；若配置外部 LLM 或 MCP
                服务，发送给这些服务的提示词、工具参数和结果可能离开本机并受相应服务条款约束。请仅配置获准使用的服务，并保护凭据、日志、备份和导出文件。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  5
                </span>
                第五条 · 部署与访问控制
              </h4>
              <p className="pl-7">
                默认 Compose 配置将 Web/API 端口 8787 发布到宿主机网络，流量代理端口 8788
                仅绑定本机回环地址。请将管理界面限制在可信网络，按需配置防火墙或反向代理，并妥善设置管理员密码及数据库凭据。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  6
                </span>
                第六条 · 结果核验
              </h4>
              <p className="pl-7">
                Agent、LLM、扫描器和外部工具的输出可能不完整或不准确。应核对原始证据、确认影响并按授权流程复测；不要仅凭自动化结论采取可能影响系统或业务的措施。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  7
                </span>
                第七条 · 合法合规使用
              </h4>
              <p className="pl-7">
                您应遵守适用于自身、目标系统和数据处理活动的法律法规、合同及组织政策，并确保获得必要的授权。各项权利、担保和责任以适用许可证及法律为准；本须知不构成法律意见，也不试图排除法律规定不得排除的责任。
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  8
                </span>
                第八条 · 须知更新
              </h4>
              <p className="pl-7">
                本须知随项目版本更新。更新日期和内容以本仓库发布文件为准；如本须知与适用许可证不一致，以许可证条款为准。阅读并确认本须知不会替代具体任务的授权、范围确认和操作审批。
              </p>
            </section>
          </div>

          <DialogFooter className="mx-0 mb-0 flex-col items-stretch gap-2 rounded-b-xl px-6 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-muted-foreground">
              {readToEnd ? "您已浏览全部条款" : "请将条款滚动至底部后再确认"}
            </p>
            <DialogClose asChild>
              <Button type="button" disabled={!readToEnd} onClick={() => updateTermsAgreement(true)}>
                我已阅读并确认使用须知
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
