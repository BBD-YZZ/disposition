"use client";

import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { SidebarMenu, SidebarMenuItem } from "@/components/ui/sidebar";
import { getInitials } from "@/lib/utils";

// 左下角只展示当前登录身份，不再提供「修改密码 / 退出登录」——
// 这两个操作统一收在右上角的账号菜单里，避免同一功能出现两个入口。
export function NavUser({
  user,
}: {
  readonly user: {
    readonly name: string;
    readonly email: string;
    readonly avatar: string;
    readonly role?: string;
  };
}) {
  const roleLabel = user.role === "admin" ? "管理员" : user.role === "member" ? "普通成员" : user.role;
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <div className="flex items-center gap-2.5 rounded-xl border border-border/50 bg-background/25 px-2 py-1.5 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0">
          <Avatar className="size-8 shrink-0 rounded-lg ring-1 ring-border/70">
            <AvatarImage src={user.avatar || undefined} alt={user.name} />
            <AvatarFallback className="rounded-lg">{getInitials(user.name)}</AvatarFallback>
          </Avatar>
          <div className="grid min-w-0 flex-1 leading-tight group-data-[collapsible=icon]:hidden">
            <span className="truncate font-medium text-sm">{user.name}</span>
            <span className="mono-label truncate text-[12px]">{user.email || roleLabel}</span>
          </div>
        </div>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
