import { expect, test } from "@playwright/test";

import { SESSION_COOKIE_NAME } from "../src/lib/auth-cookie";

test("new task requires red-team opt-in before selecting cyberspace providers", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");

  const createRequest: { body?: Record<string, unknown> } = {};

  await context.addCookies([{ name: SESSION_COOKIE_NAME, value: "1", url: baseURL }]);

  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());

    if (request.method() === "POST" && url.pathname === "/api/tasks") {
      createRequest.body = request.postDataJSON() as Record<string, unknown>;
      await route.fulfill({
        json: {
          id: "task-1",
          description: "测试对象 example.invalid",
          goal: "执行授权范围内的安全测试",
          status: "created",
          created_at: "2026-11-29T00:00:00Z",
        },
      });
      return;
    }

    if (request.method() === "GET" && url.pathname === "/api/cyberspace-search/providers") {
      await route.fulfill({
        json: {
          providers: [
            {
              id: "fofa",
              name: "FOFA",
              enabled: true,
              configured: true,
              asset_lookup_supported: false,
              subdomain_discovery_supported: true,
              discovery_capabilities: ["子域名", "ICP备案主体", "证书持有者组织", "被动服务标题/协议/端口/服务端"],
              manual_fingerprint_capabilities: ["域名产品指纹", "图标哈希按套餐"],
            },
            {
              id: "hunter_how",
              name: "hunter.how",
              enabled: true,
              configured: true,
              asset_lookup_supported: false,
              subdomain_discovery_supported: false,
              discovery_capabilities: [],
            },
          ],
        },
      });
      return;
    }

    if (request.method() === "GET" && url.pathname === "/api/tasks") {
      await route.fulfill({ json: { tasks: [], active: "" } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/task-categories") {
      await route.fulfill({ json: { categories: [] } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/llm/profiles") {
      await route.fulfill({ json: { profiles: [] } });
      return;
    }
    if (request.method() === "GET" && url.pathname === "/api/companies") {
      await route.fulfill({ json: [] });
      return;
    }

    await route.fulfill({ json: {} });
  });

  await page.goto("/function/tasks");
  await page.getByRole("button", { name: "新建任务" }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("红队专项", { exact: true })).toBeVisible();
  await expect(
    dialog.getByText(
      "勾选后会按所选来源进行被动发现，可能消耗供应商查询额度与 LLM Token。创建时确认一次授权范围；范围内归属明确的资产自动进入测试，归属存疑的高价值候选由人工复核。",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(dialog.getByText(/FOFA 还提供 ICP、\s*证书组织及被动服务信息/)).toBeVisible();
  await expect(dialog.getByText(/自动发现：子域名 \/ ICP备案主体 \/ 证书持有者组织 \/ 被动服务标题/)).toBeVisible();
  await expect(dialog.getByText("人工核验：域名产品指纹 / 图标哈希按套餐", { exact: true })).toBeVisible();

  const fofa = dialog.getByRole("checkbox", { name: /FOFA/ });
  const hunterHow = dialog.getByRole("checkbox", { name: /hunter\.how/ });
  const redTeam = dialog.getByRole("checkbox", { name: "网络空间搜索引擎（实验功能）" });
  await expect(redTeam).not.toBeChecked();
  await expect(fofa).not.toBeChecked();
  await expect(fofa).toBeDisabled();
  await expect(hunterHow).toBeDisabled();

  await dialog.getByLabel("描述").fill("测试对象 example.invalid");
  await dialog.getByLabel("目标").fill("执行授权范围内的安全测试");
  await redTeam.check();
  await dialog.getByLabel("授权范围").fill("example.invalid");
  await dialog.getByRole("checkbox", { name: /我确认以上范围已获授权/ }).check();
  await expect(fofa).toBeEnabled();
  await fofa.check();
  await redTeam.uncheck();
  await expect(fofa).not.toBeChecked();
  await expect(fofa).toBeDisabled();
  await redTeam.check();
  await fofa.check();
  await dialog.getByRole("button", { name: "创建", exact: true }).click();

  await expect(dialog).toBeHidden();
  expect(createRequest.body?.cyberspace_provider_ids).toEqual(["fofa"]);
});

test("cyberspace configuration tolerates a legacy null capability list", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");

  await context.addCookies([{ name: SESSION_COOKIE_NAME, value: "1", url: baseURL }]);
  await page.route("**/api/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/api/auth/status") {
      await route.fulfill({ json: { initialized: true } });
      return;
    }
    if (pathname === "/api/cyberspace-search/providers") {
      await route.fulfill({
        json: {
          providers: [
            {
              id: "hunter_how",
              name: "hunter.how",
              credential: "API Key",
              configured: true,
              enabled: true,
              asset_lookup_supported: false,
              discovery_capabilities: null,
            },
          ],
        },
      });
      return;
    }
    await route.fulfill({ json: {} });
  });

  await page.goto("/system/cyberspace-search");
  await expect(page.getByRole("heading", { name: "网络空间搜索引擎（实验功能）" })).toBeVisible();
  await expect(page.getByRole("list", { name: "搜索引擎配置" })).toBeVisible();
  await expect(page.getByText("仅连接测试", { exact: true })).toBeVisible();
});

test("task candidate evidence keeps the prior assessment visible after a change", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  await context.addCookies([{ name: SESSION_COOKIE_NAME, value: "1", url: baseURL }]);

  const previous = {
    sources: ["fofa"],
    ownership_evidence: ["same_root_domain"],
    service_hints: [{ source: "fofa", title: "上次供应商标题" }],
  };
  const changedTitle = "<b>变更后的供应商标题</b>";
  const writes: string[] = [];
  let changed = false;
  let reads = 0;
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (request.method() !== "GET") writes.push(pathname);
    if (pathname === "/api/tasks/42") {
      await route.fulfill({
        json: {
          id: "42",
          name: "合成资产记录",
          description: "界面回归夹具",
          goal: "查看历史证据",
          status: "done",
          created_at: "2026-11-30T00:00:00Z",
        },
      });
      return;
    }
    if (pathname === "/api/tasks/42/cyberspace-candidates") {
      reads++;
      await route.fulfill({
        json: {
          items: [
            {
              candidate_id: "synthetic-candidate-1",
              domain: "inventory.example.invalid",
              handling_status: "approved",
              evidence: changed ? { ...previous, service_hints: [{ source: "fofa", title: changedTitle }] } : previous,
              last_review: { priority: "low", assessment: "保留已记录的归属线索。", evidence: previous },
              changed_fields: changed ? ["service_hints"] : [],
            },
          ],
          has_more: false,
          limit: 50,
        },
      });
      return;
    }
    await route.fulfill({ json: {} });
  });

  await page.goto("/function/tasks/detail?id=42&tab=assets");
  await page.getByRole("button", { name: "搜索候选", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "搜索候选" });
  await expect(drawer.getByText("已人工确认", { exact: true })).toBeVisible();
  const initialReads = reads;
  changed = true;
  await drawer.getByRole("button", { name: "刷新" }).click();
  await expect(drawer.getByText("证据有变化", { exact: true })).toBeVisible();
  await drawer.getByText("inventory.example.invalid", { exact: true }).click();
  await expect(drawer.getByText("Disposition 最近获取时间 未知", { exact: true })).toBeVisible();
  await expect(drawer.getByText(changedTitle, { exact: false })).toBeVisible();
  await expect(drawer.getByText("保留已记录的归属线索。", { exact: true })).toBeVisible();
  await drawer.getByText("上次评估保存时的证据", { exact: true }).click();
  await expect(drawer.getByText("上次供应商标题", { exact: false })).toBeVisible();
  expect(reads).toBeGreaterThan(initialReads);
  expect(writes).toEqual([]);
});

test("candidate drawer distinguishes a WAF-paused Work from a blocked new address", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  await context.addCookies([{ name: SESSION_COOKIE_NAME, value: "1", url: baseURL }]);
	let batchReview: unknown;

  await page.route("**/api/**", async (route) => {
	const request = route.request();
	const { pathname } = new URL(request.url());
    if (pathname === "/api/tasks/42") {
      await route.fulfill({
        json: {
          id: "42", name: "红队专项回归", description: "目标 target.example.invalid", goal: "验证暂停与候选闭环",
          status: "running", created_at: "2026-12-01T00:00:00Z",
        },
      });
      return;
    }
	if (pathname === "/api/tasks/42/cyberspace-candidates/result-reviews" && request.method() === "POST") {
		batchReview = request.postDataJSON();
		await route.fulfill({ json: { reviewed: 1 } });
		return;
	}
    if (pathname === "/api/tasks/42/cyberspace-candidates") {
      await route.fulfill({
        json: {
          items: [
            {
              candidate_id: "waf-paused", domain: "app.target.example.invalid", collected_at: "2026-12-01T00:00:00Z",
              evidence: { sources: ["fofa"], ownership_evidence: ["same_root_domain"], service_hints: [] },
              handling_status: "auto_accepted", execution_mode: "full_asset", authorization_matched: true,
              authorization_reason: "根域名 target.example.invalid", test_state: "waf_paused", test_reason: "waf_confirmed_block",
              finding_count: 2, finding_summaries: ["已保存的验证结果"],
              waf_evidence: {
                target: "https://app.target.example.invalid/",
                status: "blocked",
                source: "runtime_observation",
                detected: true,
                confirmed: true,
                fingerprints: ["Cloudflare"],
                observed_at: "2026-12-01T00:02:00Z",
                observations: [
                  {
                    target: "https://app.target.example.invalid/",
                    status: "detected",
                    source: "wafw00f",
                    detected: true,
                    confirmed: false,
                    fingerprints: ["Cloudflare"],
                    observed_at: "2026-12-01T00:01:00Z",
                  },
                  {
                    target: "https://app.target.example.invalid:8443/",
                    status: "not_applicable",
                    source: "wafw00f",
                    detected: false,
                    confirmed: false,
                    detail: "显式 SNI 画像不能由 wafw00f 保留",
                    observed_at: "2026-12-01T00:01:01Z",
                  },
                ],
              },
            },
            {
              candidate_id: "egress-pending", domain: "redirected.example.invalid", collected_at: "2026-12-01T00:01:00Z",
              evidence: {
                sources: ["task_egress"], ownership_evidence: ["task_egress_unverified"],
                service_hints: [{ source: "task_egress", host: "redirected.example.invalid", protocol: "https", port: "443" }],
              },
              handling_status: "pending", handling_reason: "测试期间的请求被任务网络出口拦截，需人工复核目标归属。",
              authorization_matched: false, authorization_reason: "未匹配创建任务时确认的授权范围", test_state: "not_scheduled",
              finding_count: 0, finding_summaries: [],
            },
          ],
          has_more: false,
          limit: 50,
        },
      });
      return;
    }
    await route.fulfill({ json: {} });
  });

  await page.goto("/function/tasks/detail?id=42&tab=assets");
  await page.getByRole("button", { name: "搜索候选", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "搜索候选" });

  const waf = drawer.locator("li.rounded-lg").filter({ hasText: "app.target.example.invalid" });
  await waf.getByText("app.target.example.invalid", { exact: true }).click();
  await expect(waf).toContainText("因 WAF 拦截已暂停");
  await expect(waf.getByText("状态说明：已确认 WAF 拦截", { exact: true })).toBeVisible();
  await expect(waf.getByText("WAF 服务预检", { exact: true })).toBeVisible();
  await expect(waf).toContainText("https://app.target.example.invalid/");
  await expect(waf).toContainText("已识别，已降噪");
  await expect(waf).toContainText("画像不适用");
  await expect(waf).toContainText("显式 SNI 画像不能由 wafw00f 保留");
  await expect(waf.getByText("检测到明确 WAF 拦截，已暂停当前测试；可记录后续跟进，其他独立资产不受影响。", { exact: true })).toBeVisible();
  await expect(waf.getByRole("button", { name: "确认结果", exact: true })).toHaveCount(0);
  await expect(waf.getByRole("button", { name: "标记需跟进", exact: true })).toBeVisible();
	await waf.getByRole("checkbox").check();
	await drawer.getByPlaceholder("填写本批次的集中复核依据").fill("确认 WAF 拦截后等待人工安排后续路径");
	await drawer.getByRole("button", { name: "批量标记需跟进", exact: true }).click();
	await expect.poll(() => batchReview).toEqual({
		reviews: [{
			candidate_id: "waf-paused",
			decision: "follow_up",
			reason: "确认 WAF 拦截后等待人工安排后续路径",
		}],
	});

  const egress = drawer.locator("li.rounded-lg").filter({ hasText: "redirected.example.invalid" });
  await egress.getByText("redirected.example.invalid", { exact: true }).click();
  await expect(egress.getByText("待人工复核", { exact: true })).toBeVisible();
  await expect(egress.getByText("网络出口发现，归属待核实", { exact: true })).toBeVisible();
  await expect(egress).toContainText("尚未入队");
  await expect(egress).toContainText("测试期间的请求被任务网络出口拦截，需人工复核目标归属。");
  await expect(egress.getByText("测试结果复核", { exact: true })).toHaveCount(0);
});

test("registered asset lookup displays a provider fingerprint only after selecting it", async ({ context, page, baseURL }) => {
  if (!baseURL) throw new Error("Playwright baseURL is required");
  await context.addCookies([{ name: SESSION_COOKIE_NAME, value: "1", url: baseURL }]);
  const domain = "inventory.example.invalid";
  let lookupMode: unknown;
  let responseMode: "normal" | "partial" | "oversized" = "normal";
  await page.route("**/api/**", async (route) => {
    const { pathname } = new URL(route.request().url());
    switch (pathname) {
		case "/api/tasks/42/cyberspace-discovery-runs":
		  await route.fulfill({ json: { items: [] } });
		  break;
      case "/api/tasks/42":
        await route.fulfill({
          json: {
            id: "42",
            name: "合成资产",
            status: "done",
            description: domain,
            goal: "查看资产索引",
            created_at: "2026-11-30T00:00:00Z",
          },
        });
        break;
      case "/api/assets":
        await route.fulfill({ json: { assets: [{ id: 7, type: "root_domain", domain }], total: 1 } });
        break;
      case "/api/tasks/42/assets/7/cyberspace-preview":
        await route.fulfill({
          json: {
            domain,
            providers: [{ id: "fofa", name: "FOFA", lookup_ready: true, product_fingerprint_modes: ["basic", "with_icon"] }],
          },
        });
        break;
      case "/api/tasks/42/assets/7/cyberspace-observation":
        lookupMode = route.request().postDataJSON().product_fingerprint_mode;
        await route.fulfill({
          json: {
            provider: "FOFA",
            status: responseMode === "oversized" ? "unverified" : "observed",
            reason: responseMode === "oversized" ? "response_too_large" : undefined,
            queried_at: "2026-11-30T00:00:00Z",
            product_fingerprints:
              responseMode === "normal"
                ? [{ title: "合成产品标题", icon_hash: "-12", hash_kind: "FOFA icon_hash" }]
                : [{ title: "部分结果" }],
            product_fingerprints_truncated: responseMode === "partial",
          },
        });
        break;
      default:
        await route.fulfill({ json: {} });
    }
  });

  await page.goto("/function/tasks/detail?id=42&tab=assets");
  await page.getByRole("button", { name: `预览域名 ${domain} 的核验范围` }).click();
  const drawer = page.getByRole("dialog", { name: "域名核验" });
  await expect(drawer.getByText("仅核验索引记录")).toBeVisible();
  expect(lookupMode).toBeUndefined();
  await drawer.getByRole("combobox", { name: "选择核验字段" }).click();
  await page.getByRole("option", { name: "产品指纹（含图标哈希）", exact: true }).click();
  await drawer.getByRole("button", { name: "核验域名", exact: true }).click();
  await expect(drawer.getByText("FOFA icon_hash -12")).toBeVisible();
  await expect(drawer.getByText("相同指纹可能出现在不同单位，仅作为产品线索。")).toBeVisible();
  expect(lookupMode).toBe("with_icon");

  responseMode = "partial";
  await drawer.getByRole("button", { name: "核验域名", exact: true }).click();
  await expect(drawer.getByText("仅显示部分产品指纹。")).toBeVisible();
  await expect(drawer.getByText("本次索引记录未返回图标哈希。")).toHaveCount(0);

  responseMode = "oversized";
  await drawer.getByRole("button", { name: "核验域名", exact: true }).click();
  await expect(drawer.getByText("供应商回包超过大小上限，无法核验")).toBeVisible();
  await expect(drawer.getByText("图标哈希是否可用取决于供应商套餐与索引记录。")).toHaveCount(0);
});
