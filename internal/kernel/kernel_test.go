package kernel

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserDiffReplacesRotatedCredentialAtSameID(t *testing.T) {
	old := []model.UserSpec{{ID: 1, UUID: "previous"}, {ID: 2, UUID: "unchanged"}, {ID: 3, UUID: "removed"}}
	next := []model.UserSpec{{ID: 1, UUID: "new"}, {ID: 2, UUID: "unchanged", SpeedLimit: 20}, {ID: 4, UUID: "added"}}
	add, remove := UserDiff(old, next)
	if len(add) != 2 || add[0] != next[0] || add[1] != next[2] {
		t.Fatalf("unexpected additions: %+v", add)
	}
	if len(remove) != 2 || remove[0] != old[0] || remove[1] != old[2] {
		t.Fatalf("unexpected removals: %+v", remove)
	}
}
