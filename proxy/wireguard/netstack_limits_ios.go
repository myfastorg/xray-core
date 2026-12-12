//go:build ios

package wireguard

import (
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// RAPID PATCH (AmneziaWG): на iOS/tvOS сетевое расширение живёт под лимитом памяти ~50 МБ, а gVisor по
// умолчанию даёт каждому TCP-соединению буферы по 1 МБ с автоподстройкой до 4 МБ. Режем потолки: окно
// 256 КБ на приём держит ~20 Мбит/с на соединение при RTT 100 мс, а 20 параллельных загрузок — ~10 МБ
// буферов в худшем случае, лимит расширения цел (memgate моста этот стек не видит). Автоподстройка
// (moderate) включена: без неё окно так и стояло на Default 128 КБ, а до Max дорастают только потоки,
// которые его действительно выбирают.
func limitNetstackBuffers(s *stack.Stack) {
	recv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 256 << 10}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &recv)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 64 << 10, Max: 256 << 10}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &send)
}
