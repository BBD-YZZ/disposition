package agent

import (
	"fmt"
	"log"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ToolDeferBuiltin gates the M7 tool-governance behavior: with it on, every tool
// that is not core and not already deferred has its schema withheld from the
// prompt and becomes discoverable through the SDK's SearchExtraTools, then
// callable via ExecuteExtraTool. nil (the default) keeps the classic behavior —
// all schemas sent every turn — so the switch can be turned on per deployment.
var ToolDeferBuiltin func() bool

// coreToolKeep lists the tools that always keep their inline schema: the base
// file/shell set plus the handful of meta tools the model needs without looking
// them up. Everything else (domain tools, traffic tools, custom host tools) is a
// candidate for deferral — they are numerous, low-frequency and schema-heavy.
var coreToolKeep = map[string]bool{
	"Read":      true,
	"Write":     true,
	"Edit":      true,
	"MultiEdit": true,
	"LS":        true,
	"Glob":      true,
	"Grep":      true,
	"Bash":      true,
	"Sleep":     true,
	"TodoWrite": true,
	"WebFetch":  true,
	"WebSearch": true,
	"Skill":     true,
	// 后台任务的启动与取回入口。SDK 不把它们放进 defer 候选池，这里显式登记是为了
	// 防止将来有人把它们加进工具列表后被误隐藏——一旦隐藏，模型起了后台任务就取不回结果。
	"TaskOutput": true,
	"TaskStop":   true,
	"TaskList":   true,
	"Monitor":    true,
}

// orchestrationKeepInline 是编排模式强制按需披露时仍保持内联 schema 的关键工具：
// 任务写入、项目事实黑板与任务查询工具必须随时可调，避免模型把关键写入漏在检索之后。
var orchestrationKeepInline = map[string]bool{
	"report_finding":         true,
	"record_fact":            true,
	"insert_assets":          true,
	"graph_overview":         true,
	"list_findings":          true,
	"list_assets":            true,
	"get_project_fact":       true,
	"upsert_project_fact":    true,
	"list_project_facts":     true,
	"search_project_facts":   true,
	"deprecate_project_fact": true,
	"list_project_workspace": true,
	// 漏洞情报只读工具：编排/专家协作识别组件后应直接可查，不放进 deferred 检索之后。
	"search_vulns":           true,
	"get_vuln":               true,
	"search_recent_critical": true,
	"get_poc":                true,
	"search_asset_vulns":     true,
}

// backgroundTaskGuidance tells the model how to run long commands. The SDK's
// background task set is on by default, but without this line the model only
// learns about run_in_background from the Bash description and tends to block a
// turn on a multi-minute scan.
const backgroundTaskGuidance = "\n\n【长任务后台执行】预计超过 60 秒的命令（全端口扫描、目录/子域爆破、大字典枚举、批量请求等）不要在前台硬等：" +
	"Bash 传 run_in_background=true 会立即返回 task_id 与输出文件路径，之后用 TaskOutput{task_id, block:true, timeout_ms} 取结果，" +
	"TaskList 查看本会话全部后台任务，TaskStop 结束不再需要的任务。" +
	"前台命令超过超时（默认 120 秒，上限 600 秒）时系统会自动转后台并返回 task_id，这不算失败，照常用 TaskOutput 取后续输出。" +
	"需要长时间持续输出或常驻的命令（tail -f、抓包、本地服务）用 Monitor 启动。"

// backgroundTaskSection returns the guidance, or "" when background execution is
// disabled for this deployment (the tools would not exist).
func backgroundTaskSection() string {
	if actool.BackgroundTasksDisabled() {
		return ""
	}
	return backgroundTaskGuidance
}

// keepInlineTool reports whether a tool must stay in the model's inline tool list.
func keepInlineTool(name string) bool {
	if coreToolKeep[name] {
		return true
	}
	// interactive shell is part of the core file/shell workflow.
	if strings.HasPrefix(name, "shell_") {
		return true
	}
	// MCP tools carry their own deferred/gated bookkeeping from wireAgentAugment.
	if strings.HasPrefix(name, "mcp__") {
		return true
	}
	// The access tools themselves are never deferred.
	return name == actool.SearchExtraToolsName || name == actool.ExecuteExtraToolName
}

// deferNonCoreTools moves every non-core, not-yet-deferred tool into the deferred
// set so its schema stops riding along in each request. The names stay callable:
// they are added to the shared unlock set (the SDK seeds an all-unlocked set when
// no MCP wiring exists), and a guidance line tells the model to look them up with
// SearchExtraTools before use. Returns def unchanged when the switch is off or
// nothing qualifies.
func deferNonCoreTools(tools []actool.CoreTool, def DeferredInfo) DeferredInfo {
	return deferNonCoreToolsWithMode(tools, def, false)
}

// deferNonCoreToolsWithMode 在 force=true 时忽略全局开关强制执行（编排模式专用：按需披露工具 schema）。
func deferNonCoreToolsWithMode(tools []actool.CoreTool, def DeferredInfo, force bool) DeferredInfo {
	if !force && (ToolDeferBuiltin == nil || !ToolDeferBuiltin()) {
		return def
	}
	seen := make(map[string]bool, len(def.Deferred))
	for _, n := range def.Deferred {
		seen[n] = true
	}
	var added []string
	for _, t := range tools {
		if t == nil {
			continue
		}
		name := t.Name()
		if seen[name] || keepInlineTool(name) || (force && orchestrationKeepInline[name]) {
			continue
		}
		seen[name] = true
		added = append(added, name)
	}
	if len(added) == 0 {
		return def
	}
	def.Deferred = append(def.Deferred, added...)
	if def.Unlock != nil {
		def.Unlock.Add(added...)
	}
	preview := added
	if len(preview) > 6 {
		preview = preview[:6]
	}
	def.FindingGuidance += fmt.Sprintf(
		"\n\n<deferred-builtin-tools>\n除核心工具外，本会话还有 %d 个工具未直接展示参数（%s 等）。"+
			"需要时先用 %s 检索（select:<工具名> 精确取，或用中英文关键词搜描述），拿到 schema 后再用 %s 调用。"+
			"不要因为工具不在列表里就放弃，也不要绕开它用别的方式硬凑。\n</deferred-builtin-tools>",
		len(added), strings.Join(preview, ", "), actool.SearchExtraToolsName, actool.ExecuteExtraToolName)
	log.Printf("[tools] 内置工具按需注入：%d 个已转入 deferred", len(added))
	return def
}
