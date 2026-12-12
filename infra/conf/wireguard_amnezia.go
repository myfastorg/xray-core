package conf

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/wireguard"
)

// RAPID PATCH (AmneziaWG): блок "amnezia" в настройках wireguard — параметры AmneziaWG 3.1 под теми же
// именами, что в .conf (Jc, Jmin, …, HeaderProtectionKey, RandomTrailers), в camelCase.

// AmneziaRange — диапазон "a" или "a-b"; в JSON числом или строкой.
type AmneziaRange string

var amneziaRangeRe = regexp.MustCompile(`^\d{1,10}(-\d{1,10})?$`)

func (r *AmneziaRange) UnmarshalJSON(data []byte) error {
	var n json.Number
	if err := json.Unmarshal(data, &n); err == nil {
		*r = AmneziaRange(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errors.New("amnezia: range must be a number or a string")
	}
	*r = AmneziaRange(strings.TrimSpace(s))
	return nil
}

func (r AmneziaRange) build(name string) (string, error) {
	s := strings.ReplaceAll(string(r), " ", "")
	if s == "" {
		return "", nil
	}
	if !amneziaRangeRe.MatchString(s) {
		return "", errors.New("amnezia: invalid ", name, ": ", s)
	}
	lo, hi, found := strings.Cut(s, "-")
	if found {
		a, _ := strconv.ParseUint(lo, 10, 64)
		b, _ := strconv.ParseUint(hi, 10, 64)
		if a > b || b > 0xFFFFFFFF {
			return "", errors.New("amnezia: invalid ", name, ": ", s)
		}
	} else if v, _ := strconv.ParseUint(s, 10, 64); v > 0xFFFFFFFF {
		return "", errors.New("amnezia: invalid ", name, ": ", s)
	}
	return s, nil
}

// Потолки (amneziawg-go их не проверяет): на iOS буфер пакета 1700 байт — S4 + 16 + MTU сверх него
// роняли NE паникой в netstack.Read, на Windows (2016) — процесс; Jc, Jmax, S1–S3 и длина I —
// аллокации на каждом рукопожатии. Значения панелей проходят с запасом.
var amneziaMax = map[string]uint32{
	"jc": 128, "jmin": 1280, "jmax": 1280,
	"s1": 1132, "s2": 1188, "s3": 1188, "s4": 256,
}

// amneziaMaxSpecialBytes — потолок длины одного I-пакета.
const amneziaMaxSpecialBytes = 4096

// amneziaHeaderNonce — HeaderCipherNonceSize amneziawg-go: с ключом защиты заголовка каждый S ≥ 12.
const amneziaHeaderNonce = 12

var amneziaObfTag = regexp.MustCompile(`<\s*([a-z]+)\s*([^>]*)>`)

// amneziaSpecialLen — сколько байт даст I-пакет: <b 0x…> — половина hex, <r|rc|rd N> — N, прочие
// теги — по 4. Незнакомое отвергнет сам amneziawg-go.
func amneziaSpecialLen(spec string) int {
	total := 0
	for _, m := range amneziaObfTag.FindAllStringSubmatch(strings.ToLower(spec), -1) {
		arg := strings.TrimSpace(m[2])
		switch m[1] {
		case "b":
			total += len(strings.TrimPrefix(arg, "0x")) / 2
		case "r", "rc", "rd":
			n, err := strconv.Atoi(arg)
			if err != nil || n < 0 {
				return amneziaMaxSpecialBytes + 1
			}
			total += n
		default:
			total += 4
		}
		if total > amneziaMaxSpecialBytes {
			return total
		}
	}
	return total
}

// amneziaBounds — диапазон "a"/"a-b" (уже проверенный build) в числа.
func amneziaBounds(s string) (uint64, uint64) {
	lo, hi, found := strings.Cut(s, "-")
	a, _ := strconv.ParseUint(lo, 10, 64)
	b := a
	if found {
		b, _ = strconv.ParseUint(hi, 10, 64)
	}
	return a, b
}

type AmneziaWGConfig struct {
	Jc                     uint32       `json:"jc"`
	Jmin                   uint32       `json:"jmin"`
	Jmax                   uint32       `json:"jmax"`
	S1                     uint32       `json:"s1"`
	S2                     uint32       `json:"s2"`
	S3                     uint32       `json:"s3"`
	S4                     uint32       `json:"s4"`
	H1                     AmneziaRange `json:"h1"`
	H2                     AmneziaRange `json:"h2"`
	H3                     AmneziaRange `json:"h3"`
	H4                     AmneziaRange `json:"h4"`
	I1                     string       `json:"i1"`
	I2                     string       `json:"i2"`
	I3                     string       `json:"i3"`
	I4                     string       `json:"i4"`
	I5                     string       `json:"i5"`
	HeaderProtectionKey    string       `json:"headerProtectionKey"`
	ContentPaddingAddition AmneziaRange `json:"contentPaddingAddition"`
	RekeyAfterTime         AmneziaRange `json:"rekeyAfterTime"`
	RekeyTimeout           AmneziaRange `json:"rekeyTimeout"`
	RejectAfterTime        AmneziaRange `json:"rejectAfterTime"`
	KeepaliveTimeout       AmneziaRange `json:"keepaliveTimeout"`
	MaxHandshakeAttempts   AmneziaRange `json:"maxHandshakeAttempts"`
	RandomTrailers         bool         `json:"randomTrailers"`
	DisableCookies         bool         `json:"disableCookies"`
}

func (c *AmneziaWGConfig) Build() (*wireguard.AmneziaConfig, error) {
	if c == nil {
		return nil, nil
	}
	if c.Jmin > c.Jmax {
		return nil, errors.New("amnezia: jmin > jmax")
	}
	for name, v := range map[string]uint32{
		"jc": c.Jc, "jmin": c.Jmin, "jmax": c.Jmax, "s1": c.S1, "s2": c.S2, "s3": c.S3, "s4": c.S4,
	} {
		if v > amneziaMax[name] {
			return nil, errors.New("amnezia: ", name, " too large")
		}
	}
	out := &wireguard.AmneziaConfig{
		Jc: c.Jc, Jmin: c.Jmin, Jmax: c.Jmax,
		S1: c.S1, S2: c.S2, S3: c.S3, S4: c.S4,
		RandomTrailers: c.RandomTrailers, DisableCookies: c.DisableCookies,
	}
	for _, f := range []struct {
		name string
		in   AmneziaRange
		out  *string
	}{
		{"h1", c.H1, &out.H1},
		{"h2", c.H2, &out.H2},
		{"h3", c.H3, &out.H3},
		{"h4", c.H4, &out.H4},
		{"contentPaddingAddition", c.ContentPaddingAddition, &out.ContentPaddingAddition},
		{"rekeyAfterTime", c.RekeyAfterTime, &out.RekeyAfterTime},
		{"rekeyTimeout", c.RekeyTimeout, &out.RekeyTimeout},
		{"rejectAfterTime", c.RejectAfterTime, &out.RejectAfterTime},
		{"keepaliveTimeout", c.KeepaliveTimeout, &out.KeepaliveTimeout},
		{"maxHandshakeAttempts", c.MaxHandshakeAttempts, &out.MaxHandshakeAttempts},
	} {
		v, err := f.in.build(f.name)
		if err != nil {
			return nil, err
		}
		*f.out = v
	}
	// Пересекающиеся H amneziawg-go отвергает только в IpcSet — то есть при первом флоу, а не на
	// старте: «подключено, трафика нет». Ловим здесь. Незаданный H у amneziawg-go — значение по
	// умолчанию 1..4 (типы сообщений WireGuard): «h1 = 1-1000» без остальных тоже пересечение.
	var hs [][2]uint64
	for i, h := range []string{out.H1, out.H2, out.H3, out.H4} {
		lo, hi := uint64(i+1), uint64(i+1)
		if h != "" {
			lo, hi = amneziaBounds(h)
		}
		for _, o := range hs {
			if lo <= o[1] && o[0] <= hi {
				return nil, errors.New("amnezia: h", i+1, " overlaps another header range")
			}
		}
		hs = append(hs, [2]uint64{lo, hi})
	}
	is := []string{c.I1, c.I2, c.I3, c.I4, c.I5}
	last := -1
	for i, v := range is {
		v = strings.TrimSpace(v)
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, errors.New("amnezia: invalid i", i+1)
		}
		if amneziaSpecialLen(v) > amneziaMaxSpecialBytes {
			return nil, errors.New("amnezia: i", i+1, " too large")
		}
		is[i] = v
		if v != "" {
			last = i
		}
	}
	if last >= 0 {
		out.I = is[:last+1]
	}
	if c.HeaderProtectionKey != "" {
		k, err := ParseWireGuardKey(c.HeaderProtectionKey)
		if err != nil {
			return nil, errors.New("amnezia: invalid headerProtectionKey").Base(err)
		}
		out.HeaderProtectionKey = k
		// То же правило amneziawg-go (S < 12 с ключом — отказ IpcSet), но на старте.
		for i, v := range []uint32{c.S1, c.S2, c.S3, c.S4} {
			if v < amneziaHeaderNonce {
				return nil, errors.New("amnezia: s", i+1, " must be at least 12 with headerProtectionKey")
			}
		}
	}
	return out, nil
}
