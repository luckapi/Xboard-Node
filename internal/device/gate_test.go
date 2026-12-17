package device

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSharedLeases(t *testing.T) {
	url := os.Getenv("VXXPN_TEST_REDIS_URL")
	if url == "" {
		t.Skip("requires dedicated test Redis")
	}
	ctx := context.Background()
	open := func() *Gate {
		g, err := New(url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.db.Close() })
		return g
	}
	a, b := open(), open()
	const id = 90000001
	const key = "vxxpn:devices:90000001"
	if a.db.Exists(ctx, key, key+"1").Val() != 0 {
		t.Fatal("nonempty test keys")
	}
	defer a.db.Del(ctx, key, key+"1")
	first, ok := a.Acquire(ctx, id, "::ffff:192.0.2.1", 2)
	if !ok {
		t.Fatal("first")
	}
	second, ok := b.Acquire(ctx, id, "192.0.2.1", 2)
	if !ok {
		t.Fatal("roaming")
	}
	var wg sync.WaitGroup
	var n atomic.Int32
	for i := 2; i < 42; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, ok := []*Gate{a, b}[i%2].Acquire(ctx, id, fmt.Sprintf("192.0.2.%d", i), 2); ok {
				n.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if n.Load() != 1 || a.db.ZCard(ctx, key).Val() != 2 {
		t.Fatal("race", n.Load())
	}
	first()
	first()
	if err := b.renew(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Acquire(ctx, id, "192.0.2.100", 2); ok {
		t.Fatal("released remote IP")
	}
	second()
	a.db.Do(ctx, "ZADD", key, 1, "192.0.2.1")
	if _, ok := a.Acquire(ctx, id, "192.0.2.101", 2); !ok {
		t.Fatal("expiry")
	}
	for i := 1; i <= 5; i++ {
		if _, ok := b.Acquire(ctx, id*10+1, fmt.Sprintf("192.0.2.%d", i), 0); !ok {
			t.Fatal("unlimited")
		}
	}
	if a.db.ZCard(ctx, key+"1").Val() != 5 {
		t.Fatal("unlimited count")
	}
}
