package sudoku

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/pires/go-proxyproto"
)

type proxyCounts struct {
	plain, v1, v2, different uint64
}

type proxyObservations struct {
	mu     sync.Mutex
	counts proxyCounts
}

// Count authenticated sessions only. Never persist header addresses or use
// unverified claims for device limits, panel reports, or routing.
func (o *proxyObservations) record(raw, transport net.Conn) {
	c, ok := transport.(*proxyproto.Conn)
	if !ok {
		return
	}
	header := c.ProxyHeader()
	o.mu.Lock()
	defer o.mu.Unlock()
	if header == nil {
		o.counts.plain++
		return
	}
	if header.Version == 1 {
		o.counts.v1++
	} else {
		o.counts.v2++
	}
	src, _, ok := header.TCPAddrs()
	if ok && !src.IP.Equal(raw.RemoteAddr().(*net.TCPAddr).IP) {
		o.counts.different++
	}
}

func (h *Inbound) logProxyObservations() {
	defer h.wg.Done()
	nlog.Core().Info("sudoku-proxy-observe started (socket source retained)")
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			h.observations.mu.Lock()
			n := h.observations.counts
			h.observations.counts = proxyCounts{}
			h.observations.mu.Unlock()
			nlog.Core().Info(fmt.Sprintf("sudoku-proxy-minute plain=%d v1=%d v2=%d different=%d", n.plain, n.v1, n.v2, n.different))
		}
	}
}
