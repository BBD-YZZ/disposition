"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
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
  for (const route of NAV_ROUTES) {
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
          "flex h-12 shrink-0 items-center gap-2 border-b border-border/60 transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/25 [html[data-navbar-style=sticky]_&]:backdrop-blur-xl",
        )}
      >
        <div className="flex w-full items-center justify-between gap-3 px-3 lg:px-5">
          <div className="flex min-w-0 items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-1.5 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="mono-label hidden shrink-0 sm:inline">console</span>
              <span className="hidden text-muted-foreground/40 sm:inline">/</span>
              <span className="truncate text-sm font-medium tracking-tight">{label || APP_CONFIG.name}</span>
            </div>
            <SearchDialog />
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            {version && (
              <span className="hidden items-center gap-1.5 rounded-full border border-border/60 bg-background/30 px-2.5 py-1 md:inline-flex">
                <span className="size-1.5 animate-pulse rounded-full bg-emerald-400" />
                <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                  {APP_CONFIG.imageName}:{version}
                </span>
              </span>
            )}
            <UpdateBadge />
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
