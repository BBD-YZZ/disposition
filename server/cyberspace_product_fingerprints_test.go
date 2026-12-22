package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestCyberspaceManualProductFingerprintFields(t *testing.T) {
	asset := cyberspaceTaskAsset{domain: "inventory.example.invalid"}
	fofa, _ := cyberspaceProviderByID("fofa")
	basic, err := newCyberspaceProductRequest(t.Context(), fofa, asset, cyberspaceFingerprintBasic, "", "", zoomEyeGlobal)
	if err != nil || basic.URL.Query().Get("fields") != "domain,title,protocol,port,server" {
		t.Fatalf("FOFA basic request has unexpected fields: %v", err)
	}
	icon, err := newCyberspaceProductRequest(t.Context(), fofa, asset, cyberspaceFingerprintIcon, "", "", zoomEyeGlobal)
	if err != nil || !strings.HasSuffix(icon.URL.Query().Get("fields"), ",icon_hash") {
		t.Fatalf("FOFA icon request has unexpected fields: %v", err)
	}
	if len(asset.productFingerprintModes("shodan")) != 0 || len(asset.productFingerprintModes("hunter_qax")) != 0 {
		t.Fatal("preview offered fields that the domain lookup cannot return")
	}
}

func TestCyberspaceManualProductFingerprintsAreBoundToAsset(t *testing.T) {
	asset := cyberspaceTaskAsset{domain: "inventory.example.invalid", ip: netip.MustParseAddr("192.0.2.1")}
	for _, tc := range []struct {
		provider string
		mode     string
		body     string
		want     cyberspaceProductFingerprint
	}{
		{"fofa", cyberspaceFingerprintIcon, `{"error":false,"size":1,"results":[["inventory.example.invalid","Inventory","https","443","Example","-12"]]}`,
			cyberspaceProductFingerprint{Title: "Inventory", Protocol: "https", Port: 443, Server: "Example", IconHash: "-12", HashKind: "FOFA icon_hash"}},
		{"fofa", cyberspaceFingerprintBasic, `{"error":false,"size":1,"results":[["inventory.example.invalid","Inventory","https","443","Example","-12"]]}`,
			cyberspaceProductFingerprint{Title: "Inventory", Protocol: "https", Port: 443, Server: "Example"}},
		{"fofa", cyberspaceFingerprintBasic, `{"error":false,"size":1,"results":[["inventory.example.invalid","Inventory","https","65536","Example"]]}`,
			cyberspaceProductFingerprint{Title: "Inventory", Protocol: "https", Server: "Example"}},
		{"zoomeye", cyberspaceFingerprintIcon, `{"code":60000,"total":1,"data":[{"domain":"inventory.example.invalid","title":["Inventory"],"port":443,"service":"https","iconhash_md5":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}]}`,
			cyberspaceProductFingerprint{Title: "Inventory", Protocol: "https", Port: 443, IconHash: strings.Repeat("f", 32), HashKind: "ZoomEye MD5"}},
		{"quake_360", cyberspaceFingerprintBasic, `{"code":0,"data":[{"port":443,"service":{"name":"http/ssl","http":{"host":"inventory.example.invalid:443"}}}],"meta":{"pagination":{"count":1,"total":1}}}`,
			cyberspaceProductFingerprint{Protocol: "http/ssl", Port: 443}},
		{"shodan", cyberspaceFingerprintIcon, `{"ip_str":"192.0.2.1","data":[{"ip_str":"192.0.2.2","http":{"title":"Other"}},{"ip_str":"192.0.2.1","port":443,"transport":"tcp","http":{"title":"Inventory","favicon":{"hash":-12}}}]}`,
			cyberspaceProductFingerprint{Title: "Inventory", Protocol: "tcp", Port: 443, IconHash: "-12", HashKind: "Shodan favicon hash"}},
	} {
		t.Run(tc.provider+"_"+tc.mode, func(t *testing.T) {
			var result cyberspaceAssetObservation
			result.readProductFingerprints(tc.provider, asset, tc.mode, []byte(tc.body))
			if result.Status != "observed" || len(result.productFingerprints) != 1 || result.productFingerprints[0] != tc.want {
				t.Fatalf("unexpected product fingerprint response: %+v", result)
			}
			stored, err := json.Marshal(result)
			if err != nil || strings.Contains(string(stored), "Inventory") || strings.Contains(string(stored), "icon_hash") {
				t.Fatalf("manual fingerprint escaped into the stored evidence schema: %v", err)
			}
		})
	}

	result := cyberspaceAssetObservation{Status: "unverified"}
	result.readProductFingerprints("fofa", asset, cyberspaceFingerprintIcon,
		[]byte(`{"error":false,"size":1,"results":[["other.example.invalid","Other","https","443","Example","-12"]]}`))
	if result.Status != "unverified" || len(result.productFingerprints) != 0 {
		t.Fatal("unmatched domain supplied a product fingerprint")
	}
}

func TestCyberspaceManualProductFingerprintsMarkOnlyOmittedRecords(t *testing.T) {
	var observation cyberspaceAssetObservation
	for i := 1; i <= cyberspaceProductFingerprintLimit; i++ {
		observation.addProductFingerprint(cyberspaceProductFingerprint{Port: uint16(i)})
	}
	observation.addProductFingerprint(cyberspaceProductFingerprint{})
	observation.addProductFingerprint(cyberspaceProductFingerprint{Port: 1})
	if observation.productFingerprintsTruncated {
		t.Fatal("empty or duplicate records should not cause truncation")
	}
	observation.addProductFingerprint(cyberspaceProductFingerprint{IconHash: "123", HashKind: "fixture"})
	if !observation.productFingerprintsTruncated || len(observation.productFingerprints) != cyberspaceProductFingerprintLimit {
		t.Fatal("distinct record beyond the limit was not reported as omitted")
	}
	stored, err := json.Marshal(observation)
	if err != nil || strings.Contains(string(stored), "product_fingerprints") {
		t.Fatalf("manual display metadata escaped into stored evidence: %v", err)
	}
}

func TestCyberspaceManualProductResponseLimits(t *testing.T) {
	provider, _ := cyberspaceProviderByID("shodan")
	asset := cyberspaceTaskAsset{ip: netip.MustParseAddr("192.0.2.1")}
	for _, tc := range []struct {
		name, mode, status, reason string
		padding, fingerprints      int
	}{
		{"expanded manual limit", cyberspaceFingerprintIcon, "observed", "", cyberspaceProbeLimit, 1},
		{"manual response exceeds limit", cyberspaceFingerprintIcon, "unverified", "response_too_large", cyberspaceShodanProductResponseLimit, 0},
		{"ordinary lookup still uses small limit", "", "unverified", "response_too_large", cyberspaceProbeLimit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"ip_str":"192.0.2.1","data":[{"port":443,"http":{"title":"Inventory","html":"%s"}}]}`, strings.Repeat("x", tc.padding))
			search := &cyberspaceSearch{client: &http.Client{Transport: cyberspaceRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			actual := search.readAssetObservation(t.Context(), provider, asset, "", tc.mode, "", "", zoomEyeGlobal)
			if actual.Status != tc.status || actual.Reason != tc.reason || len(actual.productFingerprints) != tc.fingerprints {
				t.Fatalf("status=%s reason=%s fingerprints=%d", actual.Status, actual.Reason, len(actual.productFingerprints))
			}
		})
	}
}
