package knowledge

import "strings"

// securityAliasGroups 是内置的安全同义词/别名分组：同一组里的术语视为同一意图的
// 不同说法（中英文、简称与全称、口语与书面语）。检索时命中任意一项，会把同组其它
// 说法以较低权重（0.6）加入查询词元，提升口语化/换词问法的召回，而不依赖 LLM 改写。
//
// 约束：
//   - 不收录过于宽泛的单字/泛词（如「绕过」「漏洞」「测试」），避免任何查询都被放大；
//   - ASCII 术语按单词边界匹配（rce 不会命中 source/force）；
//   - 分组数量与扩展词元数都有上限，控制长问句的噪声与打分开销。
var securityAliasGroups = [][]string{
	// 侦察与信息收集
	{"打点", "信息收集", "资产收集", "侦察", "信息侦察", "recon", "reconnaissance", "footprinting", "枚举", "enumeration"},
	{"端口扫描", "端口探测", "port scan", "port scanning", "服务识别", "服务探测", "指纹识别", "fingerprint"},
	{"目录扫描", "目录爆破", "敏感目录", "敏感文件", "dirsearch", "目录枚举", "备份文件"},
	// 注入类
	{"sql注入", "sqli", "sql injection", "注入点"},
	{"盲注", "blind injection", "blind sqli"},
	{"布尔盲注", "boolean blind", "boolean-based blind", "boolean blind injection"},
	{"时间盲注", "time-based blind", "time blind", "time-based blind injection"},
	{"报错注入", "error-based injection", "error based sqli"},
	{"命令执行", "命令注入", "代码执行", "rce", "command injection", "command execution", "remote code execution", "os command injection"},
	{"文件包含", "rfi", "remote file inclusion", "lfi", "local file inclusion"},
	{"任意文件读取", "任意文件下载", "文件读取", "文件下载", "路径穿越", "目录穿越", "目录遍历", "path traversal", "directory traversal"},
	{"反序列化", "deserialization", "insecure deserialization", "对象注入"},
	{"模板注入", "ssti", "server-side template injection", "服务端模板注入"},
	{"ldap注入", "ldap injection", "jndi", "jndi注入"},
	// Web 与访问控制
	{"跨站脚本", "xss", "cross-site scripting", "反射型xss", "存储型xss", "dom型xss"},
	{"跨站请求伪造", "csrf", "cross-site request forgery"},
	{"服务端请求伪造", "ssrf", "server-side request forgery"},
	{"xml外部实体", "xxe", "xml external entity"},
	{"越权", "越权访问", "未授权访问", "未授权", "权限绕过", "idor", "unauthorized access", "broken access control"},
	{"提权", "权限提升", "privilege escalation", "privesc", "本地提权"},
	{"认证绕过", "登录绕过", "鉴权绕过", "auth bypass", "authentication bypass", "bypass login"},
	{"弱口令", "弱密码", "weak password", "weak credentials", "默认口令", "default credentials", "默认密码"},
	{"暴力破解", "密码爆破", "密码喷洒", "brute force", "bruteforce", "password spraying"},
	{"开放重定向", "open redirect", "url跳转"},
	{"逻辑漏洞", "业务逻辑漏洞", "business logic", "logic flaw", "业务逻辑"},
	{"敏感信息泄露", "信息泄露", "信息泄漏", "information disclosure", "source leak", "源码泄露", "源码泄漏"},
	{"jwt", "json web token", "jwt攻击", "令牌伪造", "jwt伪造"},
	{"支付漏洞", "支付逻辑", "payment logic", "订单篡改"},
	{"验证码绕过", "验证码爆破", "captcha bypass", "captcha"},
	{"会话固定", "session fixation", "会话劫持", "session hijacking"},
	// 文件上传与 WebShell
	{"文件上传", "任意文件上传", "upload", "file upload", "上传漏洞"},
	{"拿shell", "getshell", "写shell", "webshell", "web shell", "木马", "后门"},
	// 内网与代理
	{"内网穿透", "内网代理", "代理搭建", "socks5", "frp", "tunnel", "tunneling", "port forwarding", "端口转发", "反弹shell", "reverse shell"},
	// 审计、修复与利用
	{"代码审计", "白盒审计", "源码审计", "code audit", "source code review"},
	{"修复建议", "加固建议", "加固", "remediation", "mitigation", "hardening", "修复方案"},
	{"漏洞利用", "exploit", "exploitation", "poc", "利用脚本"},
	{"waf绕过", "waf bypass", "bypass waf", "绕过waf"},
	{"供应链", "供应链攻击", "supply chain", "依赖投毒"},
	// 常见组件与漏洞
	{"log4j", "log4shell", "cve-2021-44228"},
	{"shiro", "shiro550", "cve-2016-4437", "shiro反序列化"},
	{"fastjson", "fastjson反序列化"},
	{"thinkphp", "thinkphp rce", "tp漏洞", "tp5"},
	{"spring", "springboot", "spring boot", "spring4shell", "cve-2022-22965"},
	{"weblogic", "weblogic反序列化", "cve-2020-14882"},
	{"struts", "struts2", "ognl注入", "ognl"},
	{"nacos", "nacos未授权", "nacos漏洞"},
	{"redis", "redis未授权", "redis主从复制", "redis提权"},
	{"mysql", "mysql提权", "udf提权"},
	{"jenkins", "jenkins未授权", "jenkins漏洞"},
	{"swagger", "swagger-ui", "api文档泄露", "接口文档泄露"},
	{"actuator", "spring actuator", "actuator未授权", "actuator漏洞"},
	{"tomcat", "tomcat漏洞", "tomcat弱口令", "manager弱口令"},
	{"泛微", "泛微oa", "weaver", "泛微漏洞"},
	{"n day", "nday", "1day", "1day漏洞", "在野漏洞"},
}

const (
	// aliasExpansionWeight 同义词扩展词元的权重：低于用户原词（1.0），避免覆盖原意。
	aliasExpansionWeight = 0.6
	// aliasMaxGroups 单次查询最多命中的同义词组数，防止长问句触发大量扩展。
	aliasMaxGroups = 6
	// aliasMaxAddedTokens 单次查询最多新增的扩展词元数。
	aliasMaxAddedTokens = 48
)

// weightedToken 是带权重的查询词元：原词权重 1，同义词扩展权重 0.6。
type weightedToken struct {
	tok    string
	weight float64
}

// expandQueryTokens 把查询文本切成词元并按内置安全同义词表做扩展。
// 返回顺序固定（原词在前，扩展词在后），保证同一查询每次打分结果一致。
func expandQueryTokens(query string) []weightedToken {
	out := make([]weightedToken, 0, 16)
	index := make(map[string]int, 32)
	add := func(tok string, weight float64) {
		if tok == "" {
			return
		}
		if i, ok := index[tok]; ok {
			if out[i].weight < weight {
				out[i].weight = weight
			}
			return
		}
		index[tok] = len(out)
		out = append(out, weightedToken{tok: tok, weight: weight})
	}
	for _, tok := range Tokenize(query) {
		add(tok, 1)
	}
	if len(out) == 0 {
		return out
	}
	lower := strings.ToLower(query)
	groupsMatched := 0
	added := 0
	for _, group := range securityAliasGroups {
		hit := false
		for _, alias := range group {
			if containsAlias(lower, alias) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		groupsMatched++
		for _, alias := range group {
			for _, tok := range Tokenize(alias) {
				if _, exists := index[tok]; exists {
					continue
				}
				if added >= aliasMaxAddedTokens {
					break
				}
				add(tok, aliasExpansionWeight)
				added++
			}
		}
		if groupsMatched >= aliasMaxGroups || added >= aliasMaxAddedTokens {
			break
		}
	}
	return out
}

// containsAlias 判断查询文本是否包含某个同义词。ASCII 术语要求单词边界，
// 避免 rce 误命中 source / force，csrf 误命中其他英文单词；中文术语按子串匹配。
func containsAlias(haystack, alias string) bool {
	alias = strings.ToLower(strings.TrimSpace(alias))
	if alias == "" {
		return false
	}
	if !isASCIIString(alias) {
		return strings.Contains(haystack, alias)
	}
	from := 0
	for {
		rel := strings.Index(haystack[from:], alias)
		if rel < 0 {
			return false
		}
		start := from + rel
		end := start + len(alias)
		leftOK := start == 0 || !isASCIIAlnum(haystack[start-1])
		rightOK := end >= len(haystack) || !isASCIIAlnum(haystack[end])
		if leftOK && rightOK {
			return true
		}
		from = end
		if from >= len(haystack) {
			return false
		}
	}
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
