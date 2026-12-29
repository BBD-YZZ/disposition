import {
  Activity,
  Ban,
  BellRing,
  BookOpen,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Database,
  LayoutDashboard,
  type LucideIcon,
  MessagesSquare,
  Network,
  Plug,
  Radar,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Users,
  Workflow,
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
//  · 工作空间 / 资产同步 / 网络空间搜索引擎 不出现在导航里，路由与后端能力全部保留
//    （旧链接可直达），创建任务统一从任务中心发起。
//  · 智能对话 已恢复为一级入口（/chat），会话与后端能力未做改动。
//  · 工具执行 / LLM 录制 已并入仪表盘，同样只保留路由。
//  · 命令拦截 / 资产拦截 均为一级条目，选中态胶囊对全部一级项生效。
//  · 用户管理 仅管理员可用，普通成员进入会看到无权限提示。
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "chat", title: "智能对话", url: "/chat", icon: MessagesSquare },
      { id: "battle", title: "作战大屏", url: "/battle", icon: Radar },
      { id: "dashboard", title: "全局总览", url: "/dashboard", icon: LayoutDashboard },
      { id: "tasks", title: "任务中心", url: "/function/tasks", icon: Target },
      { id: "workflows", title: "流程编排", url: "/function/workflows", icon: Workflow },
      { id: "knowledge", title: "知识检索", url: "/function/knowledge", icon: BookOpen },
      { id: "findings", title: "漏洞发现", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量分析", url: "/function/traffic", icon: Activity },
      { id: "assets", title: "资产中心", url: "/function/assets", icon: Network },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "模型配置", url: "/system/llm", icon: Brain },
      { id: "observability", title: "观测成本", url: "/system/observability", icon: Activity },
      { id: "agents", title: "智能体库", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "协议扩展", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "技能中心", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "内置工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "vulnintel", title: "漏洞情报", url: "/system/vulnintel", icon: Database },
      { id: "intercept-rules", title: "命令拦截", url: "/system/intercept", icon: ShieldAlert },
      { id: "intercept-assets", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "运行日志", url: "/system/logs", icon: ScrollText },
      { id: "users", title: "用户管理", url: "/system/users", icon: Users },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
