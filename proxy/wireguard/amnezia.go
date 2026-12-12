package wireguard

import (
	"strconv"
	"strings"
)

// RAPID PATCH (AmneziaWG): ядро WireGuard здесь — amneziawg-go v3 (форк wireguard-go с обфускацией
// AmneziaWG 3.1). С пустым AmneziaConfig оно говорит обычным WireGuard (H1–H4 по умолчанию 1..4),
// поэтому обычные wireguard-outbound'ы работают как раньше.

// writeAmneziaUAPI дописывает параметры AmneziaWG в UAPI-запрос устройства. Вызывать ПОСЛЕ private_key и
// ДО первого public_key: ключи устройства в UAPI действуют только до начала секции пира. Значения
// проверены при сборке конфига (infra/conf), переводов строк в них нет.
func writeAmneziaUAPI(b *strings.Builder, a *AmneziaConfig) {
	if a == nil {
		return
	}
	num := func(key string, v uint32) {
		if v != 0 {
			b.WriteString(key + "=" + strconv.FormatUint(uint64(v), 10) + "\n")
		}
	}
	str := func(key, v string) {
		if v != "" {
			b.WriteString(key + "=" + v + "\n")
		}
	}
	num("jc", a.Jc)
	num("jmin", a.Jmin)
	num("jmax", a.Jmax)
	num("s1", a.S1)
	num("s2", a.S2)
	num("s3", a.S3)
	num("s4", a.S4)
	str("h1", a.H1)
	str("h2", a.H2)
	str("h3", a.H3)
	str("h4", a.H4)
	for i, v := range a.I {
		if i >= 5 {
			break
		}
		str("i"+strconv.Itoa(i+1), v)
	}
	str("header_protection_key", a.HeaderProtectionKey)
	str("content_padding_addition", a.ContentPaddingAddition)
	str("rekey_after_time", a.RekeyAfterTime)
	str("rekey_timeout", a.RekeyTimeout)
	str("reject_after_time", a.RejectAfterTime)
	str("keepalive_timeout", a.KeepaliveTimeout)
	str("max_handshake_attempts", a.MaxHandshakeAttempts)
	if a.RandomTrailers {
		b.WriteString("random_trailers=true\n")
	}
	if a.DisableCookies {
		b.WriteString("disable_cookies=true\n")
	}
}
