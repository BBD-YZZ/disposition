// 点火仪式：任意位置（智能对话发消息、任务中心新建任务）派发一次全局事件，
// 由挂在主布局上的 IgnitionOverlay 统一渲染满屏「收到目标」特效。
export const IGNITION_EVENT = "disposition:ignition";

export interface IgnitionDetail {
  text?: string;
  subtitle?: string;
}

/** fireIgnition 触发一次点火仪式（约 1.5s 后自动消失）。 */
export function fireIgnition(detail: IgnitionDetail = {}) {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent<IgnitionDetail>(IGNITION_EVENT, { detail }));
}
