//go:build with_quic

package nw3

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/ohmycggk/nowhere-go/wire"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

// Socket flows have no initial target. Route each destination independently
// so a second address cannot inherit the first address's routing decision.
func (h *Inbound) routeSocket(ctx context.Context, p *packetConn, metadata adapter.InboundContext) {
	if p.HandshakeSuccess() != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	peers := make(map[M.Socksaddr]*socketPeer)
	for {
		body, err := p.readBody()
		if err != nil {
			return
		}
		target, n, err := wire.DecodeTarget(body)
		if err != nil {
			continue
		}
		dst := M.Socksaddr{Addr: target.Addr, Fqdn: target.Host, Port: target.Port}
		mu.Lock()
		peer := peers[dst]
		if peer == nil && len(peers) < 64 {
			select {
			case h.flows <- struct{}{}:
				peer = &socketPeer{parent: p, dst: dst, queue: make(chan []byte, 8), done: make(chan struct{}), deadline: pipe.MakeDeadline()}
				peers[dst] = peer
				meta := metadata
				meta.Destination = dst
				go func() {
					closePeer := func(error) {
						peer.Close()
						mu.Lock()
						if peers[dst] == peer {
							delete(peers, dst)
							<-h.flows
						}
						mu.Unlock()
					}
					stop := context.AfterFunc(ctx, func() { peer.Close() })
					h.router.RoutePacketConnectionEx(ctx, peer, meta, closePeer)
					<-peer.done
					stop()
					closePeer(nil)
				}()
			default:
			}
		}
		mu.Unlock()
		if peer != nil {
			select {
			case peer.queue <- body[n:]:
			default:
			}
		}
	}
}

type socketPeer struct {
	parent   *packetConn
	dst      M.Socksaddr
	queue    chan []byte
	done     chan struct{}
	once     sync.Once
	deadline pipe.Deadline
}

func (p *socketPeer) LocalAddr() net.Addr               { return p.parent.LocalAddr() }
func (p *socketPeer) Close() error                      { p.once.Do(func() { close(p.done) }); return nil }
func (p *socketPeer) SetReadDeadline(t time.Time) error { p.deadline.Set(t); return nil }
func (p *socketPeer) SetWriteDeadline(time.Time) error  { return os.ErrInvalid }
func (p *socketPeer) SetDeadline(t time.Time) error     { return p.SetReadDeadline(t) }

func (p *socketPeer) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	select {
	case <-p.done:
		return M.Socksaddr{}, net.ErrClosed
	case <-p.deadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	case data := <-p.queue:
		_, err := b.Write(data)
		return p.dst, err
	}
}

func (p *socketPeer) WritePacket(b *buf.Buffer, src M.Socksaddr) error {
	defer b.Release()
	body, err := wire.AppendTarget(make([]byte, 0, 22+b.Len()), wire.Target{Addr: src.Addr.Unmap(), Host: src.Fqdn, Port: src.Port})
	if err != nil {
		return err
	}
	if len(body)+b.Len() > 65535 {
		return nil
	}
	return p.parent.writeBody(append(body, b.Bytes()...))
}
