"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronRight, MailIcon, PlusCircleIcon } from "lucide-react";
import { api } from "@/lib/api";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";
import type {
  NavBadge,
  NavGroup,
  NavMainItem,
  NavMainLinkItem,
  NavMainParentItem,
} from "@/navigation/sidebar/sidebar-items";

interface NavMainProps {
  readonly items: readonly NavGroup[];
}
interface NavItemProps {
  readonly item: NavMainItem;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
  readonly capsule: boolean;
}

interface NavLinkItemProps {
  readonly item: NavMainLinkItem;
  readonly isActive: boolean;
  readonly showIconFallback: boolean;
  readonly capsule: boolean;
}

interface NavLinkIconProps {
  readonly item: NavMainLinkItem;
  readonly showFallback: boolean;
}

interface NavDropdownItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly isSubItemActive: (url: string) => boolean;
}

interface NavCollapsibleItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly defaultOpen: boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly capsule: boolean;
}

/** 胶囊接管当前项底色，按钮自身就不再铺底，避免两层叠色。 */
const CAPSULE_TRANSPARENT = { "--sidebar-accent": "transparent" } as React.CSSProperties;

function CollapsedIconFallback({ title }: { title: string }) {
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-xs font-medium text-[12px] outline">
      {title.slice(0, 1)}
    </span>
  );
}

function hasSubItems(item: NavMainItem): item is NavMainParentItem {
  return Boolean(item.subItems?.length);
}

export function NavMain({ items }: NavMainProps) {
  const rawPath = usePathname();
  const { state, isMobile } = useSidebar();
  // 路由段含中文，pathname 可能是百分号编码，解码后再与导航 url 比较，保证高亮命中。
  const path = (() => {
    try {
      return decodeURIComponent(rawPath);
    } catch {
      return rawPath;
    }
  })();
  // 静态导出后的路由可能带结尾斜杠（/function/assets/），
  // 导航数据里没有，比较前统一去掉，否则高亮和胶囊整页失效。
  const trim = (value: string) => value.replace(/\/+$/, "") || "/";
  const here = trim(path);
  const hit = (url: string) => {
    const target = trim(url);
    return here === target || here.startsWith(target + "/");
  };
  const showCapsule = state === "expanded" && !isMobile;

  // 路由前缀会让父子条目同时命中（/system/intercept 是 /system/intercept/assets 的前缀），
  // 只保留最长命中的那一条，否则高亮与胶囊会落在父级上。
  const bestUrl = (() => {
    const urls = items.flatMap((group) =>
      group.items.flatMap((item) => (hasSubItems(item) ? item.subItems.map((sub) => sub.url) : [item.url])),
    );
    return urls.filter(hit).sort((a, b) => trim(b).length - trim(a).length)[0] ?? null;
  })();

  const isItemActive = (item: NavMainItem) => {
    if (hasSubItems(item)) {
      return item.subItems.some((sub) => trim(sub.url) === bestUrl);
    }

    return trim(item.url) === bestUrl;
  };

  const isSubItemActive = (url: string) => {
    return trim(url) === bestUrl;
  };

  const isSubmenuOpen = (item: NavMainParentItem) => {
    return item.subItems.some((sub) => hit(sub.url));
  };

  // 当前项胶囊：量出活动行的位置，切换时用 Web Animations 滑过去，
  // 途中沿移动方向拉长，落位带一点弹性回弹。
  const menuRef = React.useRef<HTMLDivElement | null>(null);
  const capsuleRef = React.useRef<HTMLSpanElement | null>(null);
  const lastTop = React.useRef<number | null>(null);
  const [capsule, setCapsule] = React.useState<{
    top: number;
    left: number;
    width: number;
    height: number;
  } | null>(null);

  React.useLayoutEffect(() => {
    if (!showCapsule) {
      setCapsule(null);
      lastTop.current = null;
      return;
    }
    const box = menuRef.current;
    if (!box) return;
    let frame = 0;
    const measure = () => {
      const active = box.querySelector<HTMLElement>(
        '[data-slot="sidebar-menu-button"][data-active="true"]',
      );
      // 路由切换的瞬间可能还量不到活动行，先保持原位等下一帧或 DOM 变更，
      // 不要直接置空，否则胶囊会在换页时凭空消失。
      if (!active) return;
      const boxRect = box.getBoundingClientRect();
      const rect = active.getBoundingClientRect();
      // 横向也跟随活动行，胶囊宽度与悬停底色完全对齐（菜单列表有内边距）。
      const next = {
        top: rect.top - boxRect.top,
        left: rect.left - boxRect.left,
        width: rect.width,
        height: rect.height,
      };
      setCapsule((prev) =>
        prev &&
        Math.abs(prev.top - next.top) < 0.5 &&
        Math.abs(prev.left - next.left) < 0.5 &&
        Math.abs(prev.width - next.width) < 0.5 &&
        Math.abs(prev.height - next.height) < 0.5
          ? prev
          : next,
      );
    };
    const schedule = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        measure();
        frame = requestAnimationFrame(measure);
      });
    };
    schedule();
    const observer = new ResizeObserver(schedule);
    observer.observe(box);
    // 活动项由 data-active 驱动，属性一变就重量，覆盖换页/展开子菜单的情况。
    const mutations = new MutationObserver(schedule);
    mutations.observe(box, {
      subtree: true,
      attributes: true,
      attributeFilter: ["data-active", "class"],
    });
    window.addEventListener("resize", schedule);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      mutations.disconnect();
      window.removeEventListener("resize", schedule);
    };
  }, [path, showCapsule, items]);

  React.useEffect(() => {
    const cap = capsuleRef.current;
    if (!cap || !capsule) return;
    const from = lastTop.current;
    lastTop.current = capsule.top;
    if (from === null || from === capsule.top) return;
    const distance = Math.abs(capsule.top - from);
    const stretch = 1 + Math.min(distance / 240, 0.28);
    const x = capsule.left;
    cap.animate(
      [
        { transform: `translate3d(${x}px, ${from}px, 0) scaleY(1)` },
        {
          transform: `translate3d(${x}px, ${(from + capsule.top) / 2}px, 0) scaleY(${stretch.toFixed(3)})`,
          offset: 0.55,
        },
        { transform: `translate3d(${x}px, ${capsule.top}px, 0) scaleY(1)` },
      ],
      { duration: 420, easing: "cubic-bezier(0.32, 0.92, 0.28, 1.16)" },
    );
  }, [capsule]);

  return (
    <div ref={menuRef} className="relative">
      {showCapsule && capsule && (
        <span
          ref={capsuleRef}
          aria-hidden
          className="nav-capsule"
          style={{
            left: 0,
            width: capsule.width,
            height: capsule.height,
            transform: `translate3d(${capsule.left}px, ${capsule.top}px, 0)`,
          }}
        />
      )}
      {items.map((group) => (
        <SidebarGroup key={group.id}>
          {group.label && (
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              <span>{group.label}</span>
            </SidebarGroupLabel>
          )}
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map((item) => (
                <NavItem
                  key={item.id}
                  item={item}
                  isItemActive={isItemActive}
                  isSubItemActive={isSubItemActive}
                  isSubmenuOpen={isSubmenuOpen}
                  capsule={showCapsule}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      ))}
    </div>
  );
}

function NavItem({ item, isItemActive, isSubItemActive, isSubmenuOpen, capsule }: NavItemProps) {
  const { state, isMobile } = useSidebar();
  const isCollapsedDesktop = state === "collapsed" && !isMobile;

  if (!hasSubItems(item)) {
    return (
      <NavLinkItem
        item={item}
        isActive={isItemActive(item)}
        showIconFallback={isCollapsedDesktop}
        capsule={capsule}
      />
    );
  }

  if (isCollapsedDesktop) {
    return <NavDropdownItem item={item} isActive={isItemActive(item)} isSubItemActive={isSubItemActive} />;
  }

  return (
    <NavCollapsibleItem
      item={item}
      isActive={isItemActive(item)}
      defaultOpen={isSubmenuOpen(item)}
      isSubItemActive={isSubItemActive}
      capsule={capsule}
    />
  );
}

// InterceptPendingBadge polls /api/intercept/pending every 5 s and shows a red
// count badge when there are unresolved approval requests.
function InterceptPendingBadge() {
  const [count, setCount] = React.useState(0);
  React.useEffect(() => {
    let live = true;
    async function poll() {
      try {
        const list = await api.interceptPending();
        if (live) setCount(list.length);
      } catch { /* ignore */ }
    }
    poll();
    const t = setInterval(poll, 5000);
    return () => { live = false; clearInterval(t); };
  }, []);
  if (count === 0) return null;
  return (
    <SidebarMenuBadge className="flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-primary px-1 font-medium text-[12.5px] text-primary-foreground leading-none">
      {count > 99 ? "99+" : count}
    </SidebarMenuBadge>
  );
}

function NavLinkItem({ item, isActive, showIconFallback, capsule }: NavLinkItemProps) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        aria-disabled={item.disabled}
        tooltip={item.title}
        isActive={isActive}
        style={capsule && isActive ? CAPSULE_TRANSPARENT : undefined}
      >
        <Link
          prefetch={false}
          href={item.url}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
        >
          <NavLinkIcon item={item} showFallback={showIconFallback} />
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {item.id === "approvals" ? <InterceptPendingBadge /> : <NavItemBadge badge={item.badge} />}
    </SidebarMenuItem>
  );
}

function NavLinkIcon({ item, showFallback }: NavLinkIconProps) {
  const Icon = item.icon;

  if (Icon) {
    return <Icon />;
  }

  if (showFallback) {
    return <CollapsedIconFallback title={item.title} />;
  }

  return null;
}

function NavDropdownItem({ item, isActive, isSubItemActive }: NavDropdownItemProps) {
  const Icon = item.icon;

  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon ? <Icon /> : <CollapsedIconFallback title={item.title} />}
            <span>{item.title}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>

        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-48">
          <DropdownMenuGroup>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <DropdownMenuItem key={subItem.id} asChild disabled={subItem.disabled}>
                  <Link
                    prefetch={false}
                    href={subItem.url}
                    target={subItem.newTab ? "_blank" : undefined}
                    rel={subItem.newTab ? "noreferrer" : undefined}
                    aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                    className="flex items-center gap-2"
                  >
                    {SubIcon && <SubIcon />}
                    <span>{subItem.title}</span>
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  );
}

function NavCollapsibleItem({ item, isActive, defaultOpen, isSubItemActive, capsule }: NavCollapsibleItemProps) {
  const Icon = item.icon;

  return (
    <Collapsible asChild defaultOpen={defaultOpen} className="group/collapsible">
      <SidebarMenuItem>
        <CollapsibleTrigger asChild>
          <SidebarMenuButton
            tooltip={item.title}
            isActive={isActive}
            disabled={item.disabled}
            style={capsule && isActive ? CAPSULE_TRANSPARENT : undefined}
          >
            {Icon && <Icon />}
            <span>{item.title}</span>
            <ChevronRight className="ml-auto transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
          </SidebarMenuButton>
        </CollapsibleTrigger>
        <NavItemBadge badge={item.badge} />

        <CollapsibleContent>
          <SidebarMenuSub>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <SidebarMenuSubItem key={subItem.id}>
                  <SidebarMenuSubButton
                    asChild
                    aria-disabled={subItem.disabled}
                    isActive={isSubItemActive(subItem.url)}
                  >
                    <Link
                      prefetch={false}
                      href={subItem.url}
                      target={subItem.newTab ? "_blank" : undefined}
                      rel={subItem.newTab ? "noreferrer" : undefined}
                    >
                      {SubIcon && <SubIcon />}
                      <span>{subItem.title}</span>
                    </Link>
                  </SidebarMenuSubButton>
                </SidebarMenuSubItem>
              );
            })}
          </SidebarMenuSub>
        </CollapsibleContent>
      </SidebarMenuItem>
    </Collapsible>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-full px-1.5 font-medium text-[12.5px]",
        badge === "new" && "bg-primary/10 text-primary",
        badge === "soon" && "bg-muted text-muted-foreground",
      )}
    >
      {badge === "new" ? "新" : "待定"}
    </SidebarMenuBadge>
  );
}
