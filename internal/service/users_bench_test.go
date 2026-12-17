package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserHashCompatibility(t *testing.T) {
	users := make([]model.UserSpec, 500)
	want := sha256.New()
	for i := range users {
		u := model.UserSpec{ID: i + 1, UUID: fmt.Sprintf("test-%d", i), SpeedLimit: i, DeviceLimit: 3}
		users[i] = u
		binary.Write(want, binary.LittleEndian, int64(u.ID))
		want.Write([]byte(u.UUID))
		binary.Write(want, binary.LittleEndian, int64(u.SpeedLimit))
		binary.Write(want, binary.LittleEndian, int64(u.DeviceLimit))
	}
	for range 2 {
		before := slices.Clone(users)
		if computeUserHash(users) != fmt.Sprintf("%x", want.Sum(nil)) || !slices.Equal(before, users) {
			t.Fatal("hash encoding or input order changed")
		}
		slices.Reverse(users)
	}
}

func TestBatchedCredentialChanges(t *testing.T) {
	old := []model.UserSpec{{ID: 1, UUID: "old1", SpeedLimit: 2}, {ID: 2, UUID: "old2", DeviceLimit: 3}, {ID: 3, UUID: "keep"}}
	delta := []model.UserSpec{{ID: 2, UUID: "new2", DeviceLimit: 1}, {ID: 4, UUID: "added"}, {ID: 1, UUID: "new1", SpeedLimit: 5}}
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.updateUserState(old)
	bucket := s.speedTracker.GetLimiter("old1")
	k.onRemoveUsers = func(u []model.UserSpec) {
		if !slices.Equal(u, old[:2]) {
			t.Fatalf("unexpected removals: %v", u)
		}
	}
	s.applyUserDelta(context.Background(), "add", delta)
	want := []model.UserSpec{delta[2], delta[0], old[2], delta[1]}
	if k.removeCalls != 1 || !slices.Equal(s.lastUsers, want) || s.lastUserHash != computeUserHash(want) {
		t.Fatal("incorrect delta snapshot")
	}
	if bucket == nil || s.speedTracker.GetLimiter("old1") != nil || s.speedTracker.GetLimiter("new1") != bucket || bucket.Limit() != 625000 {
		t.Fatal("speed limit not migrated")
	}
	if _, ok := s.limiter.GetDeviceLimitByUUID("old2"); ok {
		t.Fatal("stale device limit")
	}
	if limit, ok := s.limiter.GetDeviceLimitByUUID("new2"); !ok || limit != 1 {
		t.Fatal("missing new device limit")
	}
}

func BenchmarkUserSync(b *testing.B) {
	users := make([]model.UserSpec, 10000)
	for i := range users {
		users[i] = model.UserSpec{ID: i + 1, UUID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), DeviceLimit: 3}
	}
	b.Run("Hash", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			computeUserHash(users)
		}
	})
	for _, mode := range []string{"Full", "Delta1000"} {
		b.Run(mode, func(b *testing.B) {
			s := newTestService(&fakeKernel{running: true})
			s.updateUserState(users)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				users[9999].DeviceLimit = 1 + i%2
				if mode == "Full" {
					s.applyUserUpdate(context.Background(), users, computeUserHash(users))
				} else {
					s.applyUserDelta(context.Background(), "add", users[9000:])
				}
			}
		})
	}
}
