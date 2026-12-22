import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  FolderSync,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

// 所有导航标题统一为 4 个汉字，保证侧栏竖向对齐整齐。
// 说明：
//  · 工具执行 / LLM 录制 已并入仪表盘，不再单独出现在导航（路由仍可直接访问）。
//  · 网络空间搜索引擎入口已移除（路由保留，避免旧链接 404）。
//  · 资产 + 资产同步、拦截规则 + 资产拦截 收纳到同一个父级下，减少一级条目。
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "全局总览", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "智能对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务中心", url: "/function/tasks", icon: Target },
      { id: "findings", title: "漏洞发现", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量分析", url: "/function/traffic", icon: Activity },
      {
        id: "assets",
        title: "资产中心",
        icon: Network,
        subItems: [
          { id: "assets-list", title: "资产清单", url: "/function/assets", icon: Network },
          { id: "assets-sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
        ],
      },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "模型配置", url: "/system/llm", icon: Brain },
      { id: "agents", title: "智能体库", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "协议扩展", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "技能中心", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "内置工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      {
        id: "intercept",
        title: "拦截中心",
        icon: ShieldAlert,
        subItems: [
          { id: "intercept-rules", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
          { id: "intercept-assets", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
        ],
      },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "运行日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
