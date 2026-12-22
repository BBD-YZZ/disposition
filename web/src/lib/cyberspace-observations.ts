export const observationStatus = { observed: "有记录", no_record: "无记录", unverified: "无法核验" };

export const observationReasons: Record<string, string> = {
  access_denied: "账户权限或套餐不足",
  invalid_credential: "供应商拒绝鉴权",
  invalid_response: "供应商回包格式异常",
  partial_result: "当前返回页中无所查域名记录",
  rate_limited: "请求频率或套餐额度受限",
  response_too_large: "供应商回包超过大小上限，无法核验",
  timeout: "等待供应商响应超时",
};
