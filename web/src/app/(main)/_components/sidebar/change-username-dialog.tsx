"use client";

import * as React from "react";

import { toast } from "sonner";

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
import { api } from "@/lib/api";

export function ChangeUsernameDialog({
  open,
  onOpenChange,
  currentUsername,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly currentUsername: string;
}) {
  const [username, setUsername] = React.useState(currentUsername);
  const [password, setPassword] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (open) {
      setUsername(currentUsername);
      setPassword("");
    }
  }, [open, currentUsername]);

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const name = username.trim();
    if (!name || !password) {
      toast.error("请填写新用户名和当前密码");
      return;
    }
    setSaving(true);
    api
      .changeUsername(password, name)
      .then((res) => {
        toast.success(`用户名已改为 ${res.username}`);
        onOpenChange(false);
        // 顶部账号卡与侧边栏都从接口取用户名，刷新一次即可同步。
        window.location.reload();
      })
      .catch((err) => toast.error(`修改失败：${(err as Error).message}`))
      .finally(() => setSaving(false));
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>修改用户名</DialogTitle>
            <DialogDescription>
              用户名用于登录，支持字母、数字、下划线、中划线和点，长度 3–32 位。需先输入当前密码验证。
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cu-name">新用户名</Label>
              <Input
                id="cu-name"
                value={username}
                disabled={saving}
                autoComplete="username"
                className="font-mono"
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cu-password">当前密码</Label>
              <Input
                id="cu-password"
                type="password"
                autoComplete="current-password"
                value={password}
                disabled={saving}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "修改中…" : "确认修改"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
