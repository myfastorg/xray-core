package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/wireguard"
)

// RAPID PATCH (AmneziaWG): разбор блока "amnezia" в настройках wireguard.

const awgTestKey = "PfbSuVTOHcJsViturvfncob56YhhonhDFToYMrLbQS4="

func buildWG(t *testing.T, amnezia string) (*wireguard.DeviceConfig, error) {
	t.Helper()
	raw := `{"secretKey": "` + awgTestKey + `", "peers": [{"publicKey": "` + awgTestKey + `", "endpoint": "1.2.3.4:5"}]`
	if amnezia != "" {
		raw += `, "amnezia": ` + amnezia
	}
	raw += `}`
	c := &WireGuardConfig{IsClient: true}
	if err := json.Unmarshal([]byte(raw), c); err != nil {
		return nil, err
	}
	m, err := c.Build()
	if err != nil {
		return nil, err
	}
	return m.(*wireguard.DeviceConfig), nil
}

func TestWireGuardAmneziaBuild(t *testing.T) {
	cfg, err := buildWG(t, `{"jc": 6, "jmin": 74, "jmax": 203, "s1": 79, "s2": 118, "s3": 19, "s4": 23,
		"h1": 391295135, "h2": "786580816", "h3": " 1412300822 ", "h4": "100 - 200",
		"i1": "<r 76>", "i3": "<b 0xff>", "headerProtectionKey": "`+awgTestKey+`",
		"contentPaddingAddition": "19-48", "rekeyAfterTime": "101-131", "rekeyTimeout": 5,
		"rejectAfterTime": "165-214", "keepaliveTimeout": "11-17", "maxHandshakeAttempts": "25-31",
		"randomTrailers": true, "disableCookies": true}`)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Amnezia
	if a == nil {
		t.Fatal("amnezia block lost")
	}
	if a.Jc != 6 || a.Jmin != 74 || a.Jmax != 203 || a.S1 != 79 || a.S2 != 118 || a.S3 != 19 || a.S4 != 23 {
		t.Fatalf("numbers: %+v", a)
	}
	if a.H1 != "391295135" || a.H2 != "786580816" || a.H3 != "1412300822" || a.H4 != "100-200" {
		t.Fatalf("headers: %q %q %q %q", a.H1, a.H2, a.H3, a.H4)
	}
	if strings.Join(a.I, "|") != "<r 76>||<b 0xff>" {
		t.Fatalf("i: %q", a.I)
	}
	if a.HeaderProtectionKey != "3df6d2b954ce1dc26c562b6eaef7e77286f9e98861a27843153a1832b2db412e" {
		t.Fatalf("header protection key must be hex: %q", a.HeaderProtectionKey)
	}
	if a.ContentPaddingAddition != "19-48" || a.RekeyAfterTime != "101-131" || a.RekeyTimeout != "5" ||
		a.RejectAfterTime != "165-214" || a.KeepaliveTimeout != "11-17" || a.MaxHandshakeAttempts != "25-31" {
		t.Fatalf("ranges: %+v", a)
	}
	if !a.RandomTrailers || !a.DisableCookies {
		t.Fatal("flags lost")
	}
}

func TestWireGuardWithoutAmneziaStaysPlain(t *testing.T) {
	cfg, err := buildWG(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Amnezia != nil {
		t.Fatal("plain WireGuard must not get an amnezia block")
	}
}

func TestWireGuardAmneziaRejects(t *testing.T) {
	for name, block := range map[string]string{
		"jmin>jmax":        `{"jmin": 10, "jmax": 5}`,
		"bad range":        `{"h1": "1-2-3"}`,
		"reversed range":   `{"h2": "200-100"}`,
		"too big":          `{"h3": "4294967296"}`,
		"letters":          `{"rekeyTimeout": "5s"}`,
		"newline in i1":    `{"i1": "<r 1>\nprivate_key=00"}`,
		"bad hpk":          `{"headerProtectionKey": "not-a-key"}`,
		"range wrong type": `{"h4": true}`,
		"h overlap":        `{"h1": "100-200", "h2": "150-300"}`,
		"h over defaults":  `{"h1": "1-1000"}`,
		"s4 too large":     `{"s4": 1685}`,
		"jc too large":     `{"jc": 100000}`,
		"jmax too large":   `{"jmin": 10, "jmax": 70000}`,
		"i1 too large":     `{"i1": "<r 100000>"}`,
		"hpk with small s": `{"s1": 20, "s2": 20, "s3": 20, "s4": 0, "headerProtectionKey": "` + awgTestKey + `"}`,
	} {
		if _, err := buildWG(t, block); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	// reserved (WARP) и amnezia несовместимы.
	c := &WireGuardConfig{IsClient: true}
	raw := `{"secretKey": "` + awgTestKey + `", "reserved": [1,2,3], "peers": [{"publicKey": "` + awgTestKey + `", "endpoint": "1.2.3.4:5"}], "amnezia": {"jc": 1}}`
	if err := json.Unmarshal([]byte(raw), c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Build(); err == nil {
		t.Error("reserved + amnezia must be rejected")
	}
}
