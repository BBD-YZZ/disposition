package vulnintel

// semver 区间判定：把 GHSA 的 vulnerable_version_range 表达式与目标版本比较。
// GHSA 表达式只有逗号分隔的 AND 条件与显式比较算子，不需要引入 semver 库；
// 判定错方向的代价不对称（误判不受影响会让模型跳过漏洞），所以拿不准时
// 一律按「可能受影响」处理。

import (
	"fmt"
	"strconv"
	"strings"
)

// semverRange 是一条已解析的版本约束。
type semverRange struct {
	Op  string
	Ver semver
	Raw string
}

// semver 是一个可比较的版本号。
type semver struct {
	Major, Minor, Patch int
	Pre                 string
	Valid               bool
	// Comparable 为 false 表示开发/构建版本（版本号不稳定，不应与稳定版
	// 区间直接比大小），调用方走保守路径。
	Comparable bool
}

// parseSemver 解析 `1`、`1.2`、`1.2.3`、`1.2.3-alpha.1`、`v1.2.3` 等。
func parseSemver(s string) semver {
	v := semver{}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return v
	}
	pre := ""
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		pre = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	nums := make([]int, 0, 3)
	for _, p := range parts {
		if len(nums) >= 3 {
			break
		}
		digits := leadingDigits(p)
		if digits == "" {
			break
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			break
		}
		nums = append(nums, n)
	}
	if len(nums) == 0 {
		return v
	}
	v.Major = nums[0]
	if len(nums) > 1 {
		v.Minor = nums[1]
	}
	if len(nums) > 2 {
		v.Patch = nums[2]
	}
	v.Pre = pre
	v.Valid = true
	v.Comparable = isComparablePre(pre)
	return v
}

// isComparablePre 判断预发布标识是否可与稳定版比大小。规范预发布
// （alpha/beta/rc）有确定顺序；dev/snapshot/build 等开发构建没有。
func isComparablePre(pre string) bool {
	if pre == "" {
		return true
	}
	p := strings.ToLower(pre)
	for _, marker := range []string{"dev", "snapshot", "build", "nightly", "git", "dirty", "local", "patch"} {
		if strings.Contains(p, marker) {
			return false
		}
	}
	normalized := strings.TrimRight(p, "0123456789")
	switch normalized {
	case "alpha", "beta", "rc", "pre", "preview":
		return true
	}
	return false
}

// leadingDigits 取一段开头的连续数字。
func leadingDigits(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

// compareSemver 比较两个版本：-1 / 0 / 1。预发布版本小于同号正式版。
func compareSemver(a, b semver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	switch {
	case a.Pre == "" && b.Pre == "":
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	case a.Pre < b.Pre:
		return -1
	case a.Pre > b.Pre:
		return 1
	}
	return 0
}

// String 把版本还原成补零到三段的形式（1 → 1.0.0）。
func (v semver) String() string {
	if !v.Valid {
		return ""
	}
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

// ParseGhsaRange 解析 GHSA 的版本区间表达式（逗号分隔 AND 条件）。
// 解析不了的条目记在 unknown 里，调用方据此走保守路径。
func ParseGhsaRange(expr string) (conds []semverRange, unknown []string) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 {
			if v := parseSemver(fields[0]); v.Valid {
				conds = append(conds, semverRange{Op: "=", Ver: v, Raw: part})
				continue
			}
			unknown = append(unknown, part)
			continue
		}
		op := fields[0]
		switch op {
		case "<", "<=", ">", ">=", "=":
		default:
			unknown = append(unknown, part)
			continue
		}
		v := parseSemver(fields[1])
		if !v.Valid || !v.Comparable {
			unknown = append(unknown, part)
			continue
		}
		conds = append(conds, semverRange{Op: op, Ver: v, Raw: part})
	}
	return conds, unknown
}

// GhsaVersionAffected 判断目标版本是否落在 GHSA 受影响区间内。
// 拿不准（版本/区间无法解析、开发版本、空区间）时 Affected=true（保守）。
func GhsaVersionAffected(pkg GhsaPackage, targetVersion string) GhsaAffected {
	res := GhsaAffected{Package: pkg}
	target := parseSemver(targetVersion)
	if strings.TrimSpace(pkg.Range) == "" {
		res.Affected = true
		res.Reason = fmt.Sprintf("GHSA 未给出受影响版本区间（包 %s）——按可能受影响处理", pkg.Name)
		return res
	}
	conds, unknown := ParseGhsaRange(pkg.Range)
	if len(conds) == 0 {
		res.Affected = true
		res.Reason = fmt.Sprintf("GHSA 版本区间 %q 无法解析（%s）——按可能受影响处理", pkg.Range, strings.Join(unknown, "; "))
		return res
	}
	if !target.Valid {
		res.Affected = true
		res.Reason = fmt.Sprintf("目标版本 %q 无法解析，GHSA 区间为 %q——按可能受影响处理（请手工核对）", targetVersion, pkg.Range)
		return res
	}
	if !target.Comparable {
		res.Affected = true
		res.Reason = fmt.Sprintf("目标版本 %q 是开发/预发布构建（版本号不稳定），GHSA 区间为 %q——按可能受影响处理（请手工核对）", targetVersion, pkg.Range)
		return res
	}
	for _, c := range conds {
		cmp := compareSemver(target, c.Ver)
		ok := false
		switch c.Op {
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "=":
			ok = cmp == 0
		}
		if !ok {
			res.Affected = false
			res.Reason = fmt.Sprintf("版本 %s 不满足 %s（GHSA 区间 %q）", targetVersion, c.Raw, pkg.Range)
			return res
		}
	}
	res.Affected = true
	res.Reason = fmt.Sprintf("版本 %s 落在 GHSA 受影响区间 %q 内", targetVersion, pkg.Range)
	if len(unknown) > 0 {
		res.Reason += fmt.Sprintf("（区间里 %s 未识别，已按满足处理）", strings.Join(unknown, "; "))
	}
	return res
}

// GhsaRangeUndetermined 判断 GHSA 条目的版本信息是否未确认。
func GhsaRangeUndetermined(f GhsaFinding) bool {
	if len(f.Packages) == 0 {
		return true
	}
	for _, p := range f.Packages {
		if strings.TrimSpace(p.Range) == "" {
			return true
		}
	}
	return false
}
