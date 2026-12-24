"use client";

import * as React from "react";

import { KeyRoundIcon, PlusIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Deck, DeckCell, DeckGrid, PageHeader, Signal } from "@/components/instrument";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import type { AccountUser } from "@/lib/types";
import { cn } from "@/lib/utils";

const ROLE_LABEL: Record<string, string> = { admin: "管理员", member: "普通成员" };

function fmtTime(raw: string | null): string {
  if (!raw) return "—";
  return new Date(raw).toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs font-medium text-muted-foreground">{label}</Label>
      {children}
      {hint && <p className="text-[12.5px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

export default function UsersPage() {
  const current = useCurrentUser();
  const [users, setUsers] = React.useState<AccountUser[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [forbidden, setForbidden] = React.useState<string | null>(null);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState({ username: "", password: "", role: "member" });
  const [saving, setSaving] = React.useState(false);

  const [resetTarget, setResetTarget] = React.useState<AccountUser | null>(null);
  const [newPassword, setNewPassword] = React.useState("");
  const [resetting, setResetting] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setUsers(await api.users());
      setForbidden(null);
    } catch (e) {
      const msg = (e as Error).message;
      setForbidden(msg || "加载账号失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  function openCreate() {
    setForm({ username: "", password: "", role: "member" });
    setCreateOpen(true);
  }

  function submitCreate(e: React.FormEvent) {
    e.preventDefault();
    const username = form.username.trim();
    if (username.length < 3) {
      toast.error("用户名至少 3 位");
      return;
    }
    if (form.password.length < 8) {
      toast.error("密码至少 8 位");
      return;
    }
    setSaving(true);
    api
      .createUser({ username, password: form.password, role: form.role })
      .then(() => {
        toast.success(`已添加账号 ${username}`);
        setCreateOpen(false);
        load();
      })
      .catch((err) => toast.error(`添加失败：${(err as Error).message}`))
      .finally(() => setSaving(false));
  }

  function changeRole(user: AccountUser, role: string) {
    if (role === user.role) return;
    api
      .updateUser(user.id, { role })
      .then(() => {
        toast.success(`${user.username} 已设为${ROLE_LABEL[role] ?? role}`);
        load();
      })
      .catch((err) => toast.error(`调整失败：${(err as Error).message}`));
  }

  function submitReset(e: React.FormEvent) {
    e.preventDefault();
    if (!resetTarget) return;
    if (newPassword.length < 8) {
      toast.error("密码至少 8 位");
      return;
    }
    setResetting(true);
    api
      .updateUser(resetTarget.id, { password: newPassword })
      .then(() => {
        toast.success(`已重置 ${resetTarget.username} 的密码`);
        setResetTarget(null);
        setNewPassword("");
      })
      .catch((err) => toast.error(`重置失败：${(err as Error).message}`))
      .finally(() => setResetting(false));
  }

  function removeUser(user: AccountUser) {
    if (!window.confirm(`确认删除账号「${user.username}」？该操作不可撤销。`)) return;
    api
      .deleteUser(user.id)
      .then(() => {
        toast.success(`已删除账号 ${user.username}`);
        load();
      })
      .catch((err) => toast.error(`删除失败：${(err as Error).message}`));
  }

  const adminCount = users.filter((u) => u.role === "admin").length;
  const memberCount = users.length - adminCount;
  const latestLogin = users.reduce<string | null>((acc, u) => {
    if (!u.last_login_at) return acc;
    if (!acc || u.last_login_at > acc) return u.last_login_at;
    return acc;
  }, null);

  if (forbidden) {
    return (
      <div className="flex flex-1 flex-col gap-5 p-6">
        <PageHeader
          title="用户管理"
          subtitle="账号集中管理：新增成员、调整角色与重置密码；管理员账号受保护，不可删除"
        />
        <div className="flex flex-col items-center justify-center gap-3 border border-border/65 py-16 text-center">
          <ShieldCheckIcon className="size-6 text-muted-foreground/40" />
          <p className="text-[13px] text-muted-foreground">{forbidden}</p>
          <p className="text-[12.5px] text-muted-foreground">当前账号为「{ROLE_LABEL[current.role] ?? current.role}」，仅管理员可管理账号。</p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <PageHeader
        title="用户管理"
        subtitle="账号集中管理：新增成员、调整角色与重置密码；管理员账号受保护，不可删除"
        meta={
          <>
            <Signal tone="ok" label={`${adminCount} 位管理员`} pulse={false} />
            <span className="tech text-[12px] text-muted-foreground">{users.length} 个账号</span>
          </>
        }
        actions={
          <Button onClick={openCreate} size="sm" className="shrink-0">
            <PlusIcon className="size-4" />
            添加用户
          </Button>
        }
      />

      <DeckGrid cols={3}>
        <DeckCell label="账号总数" value={users.length} unit="个" hint="含管理员与普通成员" tone="primary" />
        <DeckCell
          label="角色分布"
          value={`${adminCount}/${memberCount}`}
          hint="管理员 / 普通成员"
          tone="trace"
          icon={ShieldCheckIcon}
        />
        <DeckCell
          label="最近登录"
          value={<span className="text-[13px]">{fmtTime(latestLogin)}</span>}
          hint="全部账号中最近一次登录"
          tone="ok"
        />
      </DeckGrid>

      <p className="text-[12.5px] text-muted-foreground">
        管理员可添加、改名、重置密码与调整角色；管理员账号本身不可删除，系统始终保留至少一位管理员。普通成员登录后只能使用业务功能，无法进入本页。
      </p>

      <Deck title="账号列表" hint={`${users.length} 个`}>
        {loading ? (
          <p className="tech border border-border/65 py-10 text-center text-[12.5px] text-muted-foreground">加载中…</p>
        ) : users.length === 0 ? (
          <p className="tech border border-border/65 py-10 text-center text-[12.5px] text-muted-foreground">
            （暂无账号）
          </p>
        ) : (
          <div className="divide-y divide-border/50 border border-border/65">
            <div className="hidden items-center gap-3 border-border/60 border-b px-3 py-2 md:flex">
              <span className="mono-label min-w-0 flex-1 text-[12px]">用户名</span>
              <span className="mono-label w-40 text-[12px]">角色</span>
              <span className="mono-label w-44 text-[12px]">创建时间</span>
              <span className="mono-label w-44 text-[12px]">最近登录</span>
              <span className="mono-label w-24 text-right text-[12px]">操作</span>
            </div>
            {users.map((user) => {
              const isAdmin = user.role === "admin";
              const isSelf = user.username === current.username;
              return (
                <div
                  key={user.id}
                  className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5 transition-colors hover:bg-foreground/[0.03]"
                >
                  <span className="flex min-w-0 flex-1 items-center gap-2">
                    <span className="truncate text-[13px] font-medium">{user.username}</span>
                    {isSelf && <span className="mono-label shrink-0 text-[11.5px] text-muted-foreground">当前账号</span>}
                  </span>
                  <span className="flex w-40 shrink-0 items-center gap-2">
                    <span
                      className={cn("size-1.5 shrink-0 rounded-full", isAdmin ? "bg-primary" : "bg-muted-foreground/50")}
                      aria-hidden
                    />
                    <Select value={user.role} onValueChange={(v) => changeRole(user, v)}>
                      <SelectTrigger className="h-7 w-[120px] text-[12px]" aria-label="调整角色">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="admin">管理员</SelectItem>
                        <SelectItem value="member">普通成员</SelectItem>
                      </SelectContent>
                    </Select>
                  </span>
                  <span className="w-44 text-[12.5px] text-muted-foreground">{fmtTime(user.created_at)}</span>
                  <span className="w-44 text-[12.5px] text-muted-foreground">{fmtTime(user.last_login_at)}</span>
                  <span className="ml-auto flex w-24 items-center justify-end gap-0.5">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-7 w-7 text-muted-foreground/70 hover:text-foreground"
                      onClick={() => {
                        setNewPassword("");
                        setResetTarget(user);
                      }}
                      title="重置密码"
                    >
                      <KeyRoundIcon className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className={cn(
                        "h-7 w-7",
                        isAdmin ? "cursor-not-allowed text-muted-foreground/30" : "text-muted-foreground/70 hover:text-destructive",
                      )}
                      onClick={() => removeUser(user)}
                      disabled={isAdmin}
                      title={isAdmin ? "管理员账号不可删除" : "删除账号"}
                    >
                      <Trash2Icon className="h-3.5 w-3.5" />
                    </Button>
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </Deck>

      {/* 添加用户 */}
      <Sheet open={createOpen} onOpenChange={setCreateOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <form onSubmit={submitCreate} className="flex min-h-0 flex-1 flex-col">
            <SheetHeader className="border-b px-6 py-4">
              <SheetTitle>添加用户</SheetTitle>
              <SheetDescription className="text-xs">新账号可立即用该用户名与密码登录</SheetDescription>
            </SheetHeader>

            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
              <Field label="用户名" hint="3–32 位，仅字母、数字、下划线、中划线和点">
                <Input
                  value={form.username}
                  autoComplete="off"
                  placeholder="例如 analyst01"
                  onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                />
              </Field>
              <Field label="初始密码" hint="至少 8 位，建议交由使用者登录后自行修改">
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={form.password}
                  onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                />
              </Field>
              <Field label="角色" hint="管理员可进入用户管理并维护其他账号">
                <Select value={form.role} onValueChange={(v) => setForm((f) => ({ ...f, role: v }))}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="member">普通成员</SelectItem>
                    <SelectItem value="admin">管理员</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)} disabled={saving}>
                取消
              </Button>
              <Button type="submit" disabled={saving}>
                {saving ? "添加中…" : "添加"}
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>

      {/* 重置密码 */}
      <Dialog
        open={!!resetTarget}
        onOpenChange={(open) => {
          if (!open) {
            setResetTarget(null);
            setNewPassword("");
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <form onSubmit={submitReset}>
            <DialogHeader>
              <DialogTitle>重置密码</DialogTitle>
              <DialogDescription>
                为「{resetTarget?.username}」设置新密码，保存后即可用新密码登录。
              </DialogDescription>
            </DialogHeader>
            <div className="flex flex-col gap-1.5 py-4">
              <Label htmlFor="reset-password">新密码</Label>
              <Input
                id="reset-password"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                disabled={resetting}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <p className="text-[12.5px] text-muted-foreground">至少 8 位</p>
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setResetTarget(null)} disabled={resetting}>
                取消
              </Button>
              <Button type="submit" disabled={resetting}>
                {resetting ? "保存中…" : "保存"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
