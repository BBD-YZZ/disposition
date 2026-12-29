package db

import (
	"regexp"
	"testing"
)

func TestGovDomainToolPattern(t *testing.T) {
	re := regexp.MustCompile(govDomainToolPattern)
	for _, in := range []string{
		`curl https://www.gov.cn/`,
		`https://sub.example.gov/`,
		`http://foo.gov.uk`,
		`target=www.beijing.gov.cn:8080`,
		`{"host": "test.gov"}`,
		`https://example.com/?next=//www.gov.cn/a`,
	} {
		if !re.MatchString(in) {
			t.Errorf("expected gov domain match for %q", in)
		}
	}
	for _, in := range []string{
		`curl https://example.com/`,
		`governance platform`,
		`https://mygov.example.com/`,
		`escaped = "www\u002egov\u002ecn"`, // 未还原的转义由候选文本归一化处理，正则本身不匹配
		`context: maximum token`,
	} {
		if re.MatchString(in) {
			t.Errorf("unexpected gov domain match for %q", in)
		}
	}
}
