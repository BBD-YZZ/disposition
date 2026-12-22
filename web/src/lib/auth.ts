import { clearSessionCookie, hasSessionCookie } from "./auth-cookie";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  // 登录态由后端写入的 HttpOnly JWT cookie 决定；前端只读一个不含凭据的标记 cookie。
  isLoggedIn(): boolean {
    if (typeof window === "undefined") return false;
    if (process.env.NEXT_PUBLIC_MOCK === "1") return true;
    return hasSessionCookie();
  },

  // 展示用的当前用户。用户名由后端固定，不再从 JWT payload 里解析（token 已不可读）。
  getCurrentUser(): CurrentUser | null {
    if (!this.isLoggedIn()) return null;
    return { id: "1", name: "Disposition", username: "disposition", email: "", avatar: "", role: "operator" };
  },

  // 退出登录：HttpOnly cookie 只能由后端清除，因此必须调用登出接口。
  async logout(): Promise<void> {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch {
      // 网络失败也要让本地立即退出，避免停在半登录状态。
    }
    clearSessionCookie();
    if (typeof window !== "undefined") window.location.href = "/login";
  },
};
