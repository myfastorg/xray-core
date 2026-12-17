package outbound_test

import (
	"context"
	gonet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/pipe"
)

type dialRecord struct {
	instance *core.Instance
	dest     net.Destination
}

// recordingSystemDialer records the instance carried by each system dial and
// hands out one end of an in-memory pipe.
type recordingSystemDialer struct {
	dials chan dialRecord

	access sync.Mutex
	peers  []net.Conn
}

func (d *recordingSystemDialer) Dial(ctx context.Context, _ net.Address, dest net.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	client, peer := gonet.Pipe()
	d.access.Lock()
	d.peers = append(d.peers, peer, client)
	d.access.Unlock()
	select {
	case d.dials <- dialRecord{instance: core.FromContext(ctx), dest: dest}:
	default:
	}
	return client, nil
}

func (d *recordingSystemDialer) DestIpAddress() net.IP { return nil }

func (d *recordingSystemDialer) closeAll() {
	d.access.Lock()
	defer d.access.Unlock()
	for _, c := range d.peers {
		c.Close()
	}
}

// TestMuxWorkerDialCarriesInstance checks that the connection of a mux (and
// XUDP) worker is dialed with the instance that owns the outbound handler,
// even though the dispatch that starts the worker carries no instance.
func TestMuxWorkerDialCarriesInstance(t *testing.T) {
	const port = 20443
	v, err := core.New(&core.Config{
		App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag: "mux",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				MultiplexSettings: &proxyman.MultiplexingConfig{
					Enabled:         true,
					Concurrency:     4,
					XudpConcurrency: 4,
				},
			}),
			ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{
				Vnext: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.LocalHostIP),
					Port:    port,
					User: &protocol.User{
						Account: serial.ToTypedMessage(&vless.Account{
							Id:         "27848739-7e62-4138-9fd3-098a63964b6b",
							Encryption: "none",
						}),
					},
				},
			}),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	h := v.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("mux")
	if h == nil {
		t.Fatal("no handler")
	}

	for _, target := range []net.Destination{
		net.TCPDestination(net.DomainAddress("example.com"), 80),
		net.UDPDestination(net.DomainAddress("example.com"), 53),
	} {
		t.Run(target.Network.SystemString(), func(t *testing.T) {
			dialer := &recordingSystemDialer{dials: make(chan dialRecord, 1)}
			internet.UseAlternativeSystemDialer(dialer)
			defer internet.UseAlternativeSystemDialer(nil)
			defer dialer.closeAll()

			uplinkReader, uplinkWriter := pipe.New()
			downlinkReader, downlinkWriter := pipe.New()
			defer uplinkWriter.Close()
			defer downlinkReader.Interrupt()

			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
			go h.Dispatch(ctx, &transport.Link{Reader: uplinkReader, Writer: downlinkWriter})

			select {
			case rec := <-dialer.dials:
				if rec.instance != v {
					t.Error("mux worker dial does not carry the instance of its handler")
				}
				if want := net.TCPDestination(net.LocalHostIP, port); rec.dest != want {
					t.Error("dial destination: ", rec.dest, ", want ", want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no dial from the mux worker")
			}
		})
	}
}
