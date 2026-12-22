import { deleteClientCookie, getClientCookie } from "./cookie.client";

// 会话标记：由后端在登录/初始化成功后写入的非 HttpOnly cookie。它不含任何凭据，
// 只用于前端路由守卫的快速判断；真正的 JWT 存在 HttpOnly cookie 里，页面脚本读不到，
// 因此 XSS 无法窃取登录态。
export const SESSION_COOKIE_NAME = "disposition_session";

export function hasSessionCookie(): boolean {
  if (typeof document === "undefined") return false;
  return Boolean(getClientCookie(SESSION_COOKIE_NAME));
}

export function clearSessionCookie(): void {
  if (typeof document === "undefined") return;
  deleteClientCookie(SESSION_COOKIE_NAME);
}
