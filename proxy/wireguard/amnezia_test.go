package wireguard

import (
	"strings"
	"testing"
)

func TestWriteAmneziaUAPI(t *testing.T) {
	var b strings.Builder
	writeAmneziaUAPI(&b, nil)
	if b.Len() != 0 {
		t.Fatalf("nil amnezia must write nothing, got %q", b.String())
	}

	writeAmneziaUAPI(&b, &AmneziaConfig{
		Jc: 6, Jmin: 74, Jmax: 203, S1: 79, S2: 118, S4: 23,
		H1: "391295135", H4: "100-200",
		I:                   []string{"<r 76>", "", "<b 0xff>"},
		HeaderProtectionKey: "00ff",
		RekeyAfterTime:      "101-131",
		RandomTrailers:      true,
		DisableCookies:      true,
	})
	want := "jc=6\njmin=74\njmax=203\ns1=79\ns2=118\ns4=23\nh1=391295135\nh4=100-200\ni1=<r 76>\ni3=<b 0xff>\n" +
		"header_protection_key=00ff\nrekey_after_time=101-131\nrandom_trailers=true\ndisable_cookies=true\n"
	if b.String() != want {
		t.Fatalf("UAPI:\n%s\nwant:\n%s", b.String(), want)
	}
}
