package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	cyberspaceFingerprintBasic           = "basic"
	cyberspaceFingerprintIcon            = "with_icon"
	cyberspaceProductFingerprintLimit    = 8
	cyberspaceShodanProductResponseLimit = 1 << 20
)

// Only the manual lookup response exposes these fields. The evidence receipt retains the presence summary.
type cyberspaceProductFingerprint struct {
	Title    string `json:"title,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port,omitempty"`
	Server   string `json:"server,omitempty"`
	IconHash string `json:"icon_hash,omitempty"`
	HashKind string `json:"hash_kind,omitempty"`
}

func (a cyberspaceTaskAsset) productFingerprintModes(provider string) []string {
	if a.ip.IsValid() {
		if provider == "shodan" {
			return []string{cyberspaceFingerprintIcon}
		}
		return nil
	}
	switch provider {
	case "fofa", "zoomeye":
		return []string{cyberspaceFingerprintBasic, cyberspaceFingerprintIcon}
	case "quake_360":
		return []string{cyberspaceFingerprintBasic}
	default:
		return nil
	}
}

func cyberspaceManualFingerprintCapabilities(provider string) []string {
	switch provider {
	case "fofa", "zoomeye":
		return []string{"域名产品指纹", "图标哈希按套餐"}
	case "shodan":
		return []string{"公网 IP 产品指纹"}
	case "quake_360":
		return []string{"域名服务协议与端口"}
	default:
		return nil
	}
}

func newCyberspaceProductRequest(ctx context.Context, provider cyberspaceProvider, asset cyberspaceTaskAsset, mode, key, account string, region cyberspaceZoomEyeRegion) (*http.Request, error) {
	switch provider.id {
	case "shodan":
		query := url.Values{"key": {key}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.shodan.io/shodan/host/"+url.PathEscape(asset.ip.String())+"?"+query.Encode(), nil)
		if err == nil {
			req.Header.Set("Accept", "application/json")
		}
		return req, err
	case "zoomeye":
		fields := "domain,title,service,port,header.server.name"
		if mode == cyberspaceFingerprintIcon {
			fields += ",iconhash_md5"
		}
		return newCyberspaceZoomEyeRequest(ctx, cyberspaceExactDomainQuery(asset.domain), fields, "web", key, region)
	}
	req, err := newCyberspaceDomainRequest(ctx, provider, asset.domain, key, account, region)
	if err != nil {
		return nil, err
	}
	if provider.id == "fofa" {
		fields := "domain,title,protocol,port,server"
		if mode == cyberspaceFingerprintIcon {
			fields += ",icon_hash"
		}
		q := req.URL.Query()
		q.Set("fields", fields)
		req.URL.RawQuery = q.Encode()
	}
	return req, nil
}

func (o *cyberspaceAssetObservation) addProductFingerprint(fingerprint cyberspaceProductFingerprint) {
	if o.productFingerprintsTruncated {
		return
	}
	fingerprint.Title = cyberspaceFingerprintText(fingerprint.Title)
	fingerprint.Protocol = cyberspaceFingerprintText(fingerprint.Protocol)
	fingerprint.Server = cyberspaceFingerprintText(fingerprint.Server)
	if fingerprint == (cyberspaceProductFingerprint{}) || slices.Contains(o.productFingerprints, fingerprint) {
		return
	}
	if len(o.productFingerprints) >= cyberspaceProductFingerprintLimit {
		o.productFingerprintsTruncated = true
		return
	}
	o.productFingerprints = append(o.productFingerprints, fingerprint)
}

func cyberspaceFingerprintText(value string) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value))
	runes := []rune(value)
	if len(runes) > 160 {
		return string(runes[:160])
	}
	return value
}

func (o *cyberspaceAssetObservation) readProductFingerprints(provider string, asset cyberspaceTaskAsset, mode string, body []byte) {
	switch provider {
	case "fofa":
		o.readFOFAProductFingerprint(asset.domain, mode == cyberspaceFingerprintIcon, body)
	case "zoomeye":
		o.readZoomEyeProductFingerprint(asset.domain, mode == cyberspaceFingerprintIcon, body)
	case "shodan":
		o.readShodanProductFingerprints(asset.ip, body)
	case "quake_360":
		o.readQuakeObservation(asset.domain, body)
		if o.Status == "observed" {
			var data struct {
				Rows []struct {
					Port    uint16 `json:"port"`
					Service struct {
						Name string `json:"name"`
					} `json:"service"`
				} `json:"data"`
			}
			if json.Unmarshal(body, &data) == nil && len(data.Rows) == 1 {
				row := data.Rows[0]
				o.addProductFingerprint(cyberspaceProductFingerprint{Port: row.Port, Protocol: row.Service.Name})
			}
		}
	}
}

func (o *cyberspaceAssetObservation) readFOFAProductFingerprint(domain string, withIcon bool, body []byte) {
	var data struct {
		Error *bool      `json:"error"`
		Total *uint64    `json:"size"`
		Rows  [][]string `json:"results"`
	}
	if json.Unmarshal(body, &data) != nil || data.Error == nil {
		return
	}
	if *data.Error {
		o.Reason = "request_rejected"
		return
	}
	if data.Total == nil || data.Rows == nil {
		return
	}
	if len(data.Rows) == 0 {
		o.readExactMatch(domain, *data.Total, nil)
		return
	}
	if len(data.Rows) != 1 || len(data.Rows[0]) < 5 || len(data.Rows[0]) > 6 {
		return
	}
	row := data.Rows[0]
	o.readExactMatch(domain, *data.Total, &row[0])
	if o.Status != "observed" {
		return
	}
	fingerprint := cyberspaceProductFingerprint{Title: row[1], Protocol: row[2], Server: row[4]}
	if port, err := strconv.ParseUint(row[3], 10, 16); err == nil {
		fingerprint.Port = uint16(port)
	}
	if withIcon && len(row) == 6 {
		if n, err := strconv.ParseInt(row[5], 10, 64); err == nil {
			fingerprint.IconHash, fingerprint.HashKind = strconv.FormatInt(n, 10), "FOFA icon_hash"
		}
	}
	o.addProductFingerprint(fingerprint)
}

func (o *cyberspaceAssetObservation) readZoomEyeProductFingerprint(domain string, withIcon bool, body []byte) {
	o.readZoomEyeObservation(domain, false, body)
	if o.Status != "observed" {
		return
	}
	var data struct {
		Rows []struct {
			Title   []string `json:"title"`
			Service string   `json:"service"`
			Port    uint16   `json:"port"`
			Server  string   `json:"header.server.name"`
			IconMD5 string   `json:"iconhash_md5"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &data) != nil || len(data.Rows) != 1 {
		return
	}
	row := data.Rows[0]
	fingerprint := cyberspaceProductFingerprint{Protocol: row.Service, Port: row.Port, Server: row.Server}
	if len(row.Title) > 0 {
		fingerprint.Title = row.Title[0]
	}
	if withIcon && len(row.IconMD5) == 32 {
		if _, err := hex.DecodeString(row.IconMD5); err == nil {
			fingerprint.IconHash, fingerprint.HashKind = strings.ToLower(row.IconMD5), "ZoomEye MD5"
		}
	}
	o.addProductFingerprint(fingerprint)
}

func (o *cyberspaceAssetObservation) readShodanProductFingerprints(target netip.Addr, body []byte) {
	var data struct {
		IP    string          `json:"ip_str"`
		Error json.RawMessage `json:"error"`
		Rows  []struct {
			IP        string `json:"ip_str"`
			Port      uint16 `json:"port"`
			Transport string `json:"transport"`
			HTTP      *struct {
				Title   string `json:"title"`
				Server  string `json:"server"`
				Favicon struct {
					Hash *int32 `json:"hash"`
				} `json:"favicon"`
			} `json:"http"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &data) != nil || !target.IsValid() || !sameCyberspaceProductIP(data.IP, target) || data.Rows == nil || len(data.Error) != 0 {
		return
	}
	if len(data.Rows) == 0 {
		o.Status, o.Reason = "no_record", ""
		return
	}
	for _, row := range data.Rows {
		if row.IP != "" && !sameCyberspaceProductIP(row.IP, target) {
			continue
		}
		o.Status, o.Reason = "observed", ""
		if row.HTTP != nil {
			fingerprint := cyberspaceProductFingerprint{Title: row.HTTP.Title, Server: row.HTTP.Server, Port: row.Port, Protocol: row.Transport}
			if row.HTTP.Favicon.Hash != nil {
				fingerprint.IconHash, fingerprint.HashKind = strconv.FormatInt(int64(*row.HTTP.Favicon.Hash), 10), "Shodan favicon hash"
			}
			o.addProductFingerprint(fingerprint)
		}
	}
}

func sameCyberspaceProductIP(raw string, target netip.Addr) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Unmap() == target
}
