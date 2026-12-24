"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Signal } from "@/components/instrument";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { AccountSwitcher } from "./sidebar/account-switcher";

import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { UpdateBadge } from "./update-badge";

// 从导航表反推当前页标题，避免为顶栏再维护一份路由→名称映射。
const NAV_ROUTES: { url: string; title: string }[] = (() => {
  const out: { url: string; title: string }[] = [];
  for (const group of sidebarItems) {
    for (const item of group.items) {
      const subs = item.subItems;
      if (subs && subs.length > 0) {
        for (const sub of subs) out.push({ url: sub.url, title: sub.title });
        continue;
      }
      if ("url" in item) out.push({ url: item.url, title: item.title });
    }
  }
  return out;
})();

// 不在侧栏里的路由（旧链接直达），单独补标题，避免顶栏回落到品牌名。
const EXTRA_ROUTES: { url: string; title: string }[] = [
  { url: "/chat", title: "智能对话" },
  { url: "/function/commands", title: "工具执行" },
  { url: "/function/llm-records", title: "LLM 录制" },
  { url: "/function/sync", title: "资产同步" },
  { url: "/function/workspace", title: "工作空间" },
  { url: "/system/cyberspace-search", title: "网络空间搜索" },
];

function routeLabel(rawPath: string): string {
  const path = (() => {
    try {
      return decodeURIComponent(rawPath);
    } catch {
      return rawPath;
    }
  })().replace(/\/+$/, "");

  let match = "";
  let title = "";
  for (const route of [...NAV_ROUTES, ...EXTRA_ROUTES]) {
    if ((path === route.url || path.startsWith(`${route.url}/`)) && route.url.length > match.length) {
      match = route.url;
      title = route.title;
    }
  }
  return title;
}

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，
  // 先去掉尾斜杠再判前缀，否则列表页会被误判成详情页而丢掉全局头部。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const label = routeLabel(pathname);
  const [version, setVersion] = useState("");

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "relative flex h-12 shrink-0 items-center border-border border-b",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:bg-background",
        )}
      >
        <div className="flex w-full items-center justify-between gap-3 px-3 lg:px-5">
          <div className="flex min-w-0 items-center gap-2">
            <SidebarTrigger className="-ml-1" />
            <span className="truncate font-medium text-[13.5px]">{label || APP_CONFIG.name}</span>
            <SearchDialog />
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Signal tone="ok" label="在线" className="mr-1 hidden md:inline-flex" />
            {version && (
              <span className="tech hidden text-[13px] text-muted-foreground md:inline">
                {APP_CONFIG.imageName} v{version}
              </span>
            )}
            <UpdateBadge />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden px-4 py-4 has-data-[content-padding=false]:p-0 md:px-6 md:py-5 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
