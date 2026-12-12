package wireguard_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/crypto/curve25519"
)

// RAPID PATCH (AmneziaWG): сквозной тест wireguard-outbound'а против НАСТОЯЩЕГО amneziawg-go v3 сервера со
// всеми параметрами AWG 3.1. Ловит и потерю правки bind.go (обнуление байтов 1–3 на приёме ломает ответ
// хендшейка), и потерю блока amnezia (сервер не узнаёт пакеты с чужими H/S).

func awgKeypair(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "udp":
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	default:
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
}

type awgServer struct {
	port   int
	pub    []byte
	hpk    []byte
	closer func()
}

// startAWGServer поднимает amneziawg-go в userspace netstack (10.8.1.1) с эхо-сервером на :7 внутри туннеля.
func startAWGServer(t *testing.T, clientPub []byte, h1 string) *awgServer {
	t.Helper()
	priv, pub := awgKeypair(t)
	hpk := make([]byte, 32)
	rand.Read(hpk)
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.8.1.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "awg-srv: "))
	port := freePort(t, "udp")
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\njc=6\njmin=74\njmax=203\ns1=79\ns2=118\ns3=19\ns4=23\n"+
		"h1=%s\nh2=786580816\nh3=1412300822\nh4=2109026782\nheader_protection_key=%s\n"+
		"content_padding_addition=19-48\nrandom_trailers=true\ndisable_cookies=true\n"+
		"public_key=%s\nallowed_ip=10.8.1.2/32\n",
		hex.EncodeToString(priv), port, h1, hex.EncodeToString(hpk), hex.EncodeToString(clientPub))
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return &awgServer{port: port, pub: pub, hpk: hpk, closer: func() { ln.Close(); dev.Close() }}
}

func startAWGClient(t *testing.T, srv *awgServer, clientPriv []byte, inPort int) *core.Instance {
	t.Helper()
	cfgJSON := fmt.Sprintf(`{
  "log": {"loglevel": "none"},
  "inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "dokodemo-door",
    "settings": {"address": "10.8.1.1", "port": 7, "network": "tcp"}}],
  "outbounds": [{"protocol": "wireguard", "settings": {
    "secretKey": %q, "address": ["10.8.1.2/32"], "mtu": 1280, "noKernelTun": true,
    "peers": [{"publicKey": %q, "endpoint": "127.0.0.1:%d", "allowedIPs": ["0.0.0.0/0"], "keepAlive": 25}],
    "amnezia": {"jc": 6, "jmin": 74, "jmax": 203, "s1": 79, "s2": 118, "s3": 19, "s4": 23,
      "h1": 391295135, "h2": "786580816", "h3": "1412300822", "h4": "2109026782",
      "i1": "<r 76>", "headerProtectionKey": %q, "contentPaddingAddition": "19-48",
      "rekeyAfterTime": "101-131", "rekeyTimeout": "4-7", "rejectAfterTime": "165-214",
      "keepaliveTimeout": "11-17", "maxHandshakeAttempts": "25-31",
      "randomTrailers": true, "disableCookies": true}}}]
}`, inPort, base64.StdEncoding.EncodeToString(clientPriv), base64.StdEncoding.EncodeToString(srv.pub), srv.port,
		base64.StdEncoding.EncodeToString(srv.hpk))
	jc, err := serial.DecodeJSONConfig(strings.NewReader(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := jc.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst
}

func echoThrough(inPort int, payload []byte, deadline time.Duration) error {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inPort), deadline)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(deadline))
	if _, err := c.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo mismatch")
	}
	return nil
}

func TestAmneziaWG31EndToEnd(t *testing.T) {
	clientPriv, clientPub := awgKeypair(t)
	srv := startAWGServer(t, clientPub, "391295135")
	defer srv.closer()
	inPort := freePort(t, "tcp")
	inst := startAWGClient(t, srv, clientPriv, inPort)
	defer inst.Close()

	payload := make([]byte, 256<<10)
	rand.Read(payload)
	if err := echoThrough(inPort, payload, 15*time.Second); err != nil {
		t.Fatalf("AWG 3.1 через wireguard-outbound не прошёл: %v", err)
	}
}

func TestAmneziaWG31HeaderMismatchFails(t *testing.T) {
	clientPriv, clientPub := awgKeypair(t)
	srv := startAWGServer(t, clientPub, "391295136") // клиент шлёт H1=391295135
	defer srv.closer()
	inPort := freePort(t, "tcp")
	inst := startAWGClient(t, srv, clientPriv, inPort)
	defer inst.Close()

	if err := echoThrough(inPort, []byte("ping"), 3*time.Second); err == nil {
		t.Fatal("с чужим H1 связи быть не должно: обфускация не применилась")
	}
}

// RAPID PATCH: устройство, конфиг которого не принят (не разрешился адрес сервера), — одно на
// обработчик. Раньше каждый новый флоу создавал ещё одно (~3×NumCPU горутин, читающих общий tun).
func TestWireGuardFailedDeviceNotMultiplied(t *testing.T) {
	priv, _ := awgKeypair(t)
	_, pub := awgKeypair(t)
	inPort := freePort(t, "tcp")
	cfgJSON := fmt.Sprintf(`{
  "log": {"loglevel": "none"},
  "inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "dokodemo-door",
    "settings": {"address": "10.8.1.1", "port": 7, "network": "tcp"}}],
  "outbounds": [{"protocol": "wireguard", "settings": {
    "secretKey": %q, "address": ["10.8.1.2/32"], "mtu": 1280, "noKernelTun": true,
    "peers": [{"publicKey": %q, "endpoint": "awg-zombie-check.invalid:51820"}],
    "amnezia": {"jc": 4, "jmin": 40, "jmax": 70, "h1": "100", "h2": "200", "h3": "300", "h4": "400"}}}]
}`, inPort, base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub))
	jc, err := serial.DecodeJSONConfig(strings.NewReader(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := jc.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	_ = echoThrough(inPort, []byte("x"), 2*time.Second) // первый флоу создаёт устройство
	time.Sleep(200 * time.Millisecond)
	base := runtime.NumGoroutine()
	for i := 0; i < 10; i++ {
		_ = echoThrough(inPort, []byte("x"), 500*time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	// Без правки +10 устройств — сотни горутин. Запас на хвосты самих флоу.
	if grown := runtime.NumGoroutine() - base; grown > 40 {
		t.Fatalf("горутин стало больше на %d: неудачное устройство множится на каждый флоу", grown)
	}
}
