"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = {
  id: "1",
  name: "disposition",
  username: "disposition",
  email: "",
  avatar: "",
  role: "operator",
};

// 当前账号信息：登录态来自标记 cookie，用户名从 /api/auth/me 取（可自定义）。
export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    const u = auth.getCurrentUser();
    if (!u) return;
    setUser(u);
    let alive = true;
    api
      .me()
      .then((me) => {
        if (!alive || !me?.username) return;
        setUser({ ...u, name: me.username, username: me.username });
      })
      .catch(() => {
        /* 取不到就沿用默认展示名 */
      });
    return () => {
      alive = false;
    };
  }, []);

  return user;
}
