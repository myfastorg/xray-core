//go:build !ios

package wireguard

import "gvisor.dev/gvisor/pkg/tcpip/stack"

// RAPID PATCH (AmneziaWG): вне iOS буферы gVisor остаются апстримными.
func limitNetstackBuffers(*stack.Stack) {}
