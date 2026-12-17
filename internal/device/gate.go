// Package device shares one WHMCS installation's service leases across nodes.
package device

import (
	"context"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/redis/go-redis/v9"
)

// Shared is installed before workers start, never during a reload.
var Shared *Gate

type lease struct{ key, ip string }
type Gate struct {
	db     *redis.Client
	mu     sync.Mutex
	active map[lease]int
}

// Use Redis time so skew between VPS clocks cannot steal a slot.
// No DEL on disconnect: another VPS may still be using the same IP.
const claim = `
local now=tonumber(redis.call('TIME')[1])
local key=KEYS[1]
local limit=tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE',key,'-inf',now)
if limit>0 and redis.call('ZCARD',key)>=limit and not redis.call('ZSCORE',key,ARGV[1]) then
 return 0
end
redis.call('ZADD',key,now+90,ARGV[1])
redis.call('EXPIRE',key,91)
return 1`

func New(url string) (*Gate, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	opt.MaxRetries = -1
	opt.DialTimeout = 800 * time.Millisecond
	opt.ReadTimeout = time.Second
	opt.WriteTimeout = time.Second
	opt.ContextTimeoutEnabled = true
	db := redis.NewClient(opt)
	if err = db.Ping(context.Background()).Err(); err != nil {
		db.Close()
		return nil, err
	}
	return &Gate{db: db, active: make(map[lease]int)}, nil
}

func (g *Gate) Acquire(ctx context.Context, id int, source string, limit int) (func(), bool) {
	ip, err := netip.ParseAddr(source)
	if err != nil || id <= 0 || !ip.IsValid() || ip.IsUnspecified() || limit < 0 {
		return nil, false
	}
	l := lease{"vxxpn:devices:" + strconv.Itoa(id), ip.Unmap().WithZone("").String()}
	g.mu.Lock()
	if g.active[l] > 0 {
		g.active[l]++
		g.mu.Unlock()
		return g.release(l), true
	}
	g.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	ok, err := g.db.Eval(ctx, claim, []string{l.key}, l.ip, limit).Int()
	if err != nil {
		return nil, limit == 0
	}
	if ok != 1 {
		return nil, false
	}
	g.mu.Lock()
	g.active[l]++
	g.mu.Unlock()
	return g.release(l), true
}

func (g *Gate) release(l lease) func() {
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active[l]--
		if g.active[l] == 0 {
			delete(g.active, l)
		}
	})
}

func (g *Gate) Run(ctx context.Context) {
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	defer g.db.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := g.renew(ctx); err != nil {
				nlog.Core().Warn("device lease refresh failed")
			}
		}
	}
}

func (g *Gate) renew(ctx context.Context) error {
	g.mu.Lock()
	batch := make([]lease, 0, len(g.active))
	for l := range g.active {
		batch = append(batch, l)
	}
	g.mu.Unlock()
	for len(batch) > 0 {
		n := min(256, len(batch))
		_, err := g.db.Pipelined(ctx, func(p redis.Pipeliner) error {
			for _, l := range batch[:n] {
				// Already-admitted connections survive plan reductions and Redis restarts.
				p.Eval(ctx, claim, []string{l.key}, l.ip, 0)
			}
			return nil
		})
		if err != nil {
			return err
		}
		batch = batch[n:]
	}
	return nil
}
