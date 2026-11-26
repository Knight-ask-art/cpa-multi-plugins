package scheduler

import (
	"testing"
	"time"

	"github.com/mmqz/cpa-multi-plugins/plugins/trae/auth"
	"github.com/mmqz/cpa-multi-plugins/plugins/trae/pool"
	"github.com/mmqz/cpa-multi-plugins/plugins/trae/upstream"
)

// v0.12.81 保活：刷新失败退避 30m 起翻倍、6h 封顶。
func TestKeepAliveRetryDelay(t *testing.T) {
	cases := []struct {
		fails int
		want  time.Duration
	}{
		{0, 30 * time.Minute},
		{1, 30 * time.Minute},
		{2, 1 * time.Hour},
		{3, 2 * time.Hour},
		{4, 4 * time.Hour},
		{5, 6 * time.Hour},  // 8h → 封顶 6h
		{50, 6 * time.Hour}, // 不会无限增长
	}
	for _, c := range cases {
		if got := keepAliveRetryDelay(c.fails); got != c.want {
			t.Errorf("keepAliveRetryDelay(%d) = %s, want %s", c.fails, got, c.want)
		}
	}
}

// 当日签到补做：过了签到时刻且今天还没跑过。
func TestCheckinDue(t *testing.T) {
	now := time.Date(2026, 10, 17, 12, 30, 0, 0, time.Local)
	day := now.YearDay()
	if !checkinDue(now, 0, 0) {
		t.Error("noon with no check-in yet today must be due")
	}
	if checkinDue(now, 0, day) {
		t.Error("already ran today must not be due")
	}
	if checkinDue(now, 13, 0) {
		t.Error("before the daily hour must not be due")
	}
	if !checkinDue(time.Date(2026, 10, 17, 13, 0, 0, 0, time.Local), 13, day-1) {
		t.Error("new day at the daily hour must be due")
	}
}

// RunKeepAlive 必须先把磁盘上的凭据同步进池子 —— 宿主重启后池子是空的，
// 不同步就永远是"零账号保活"。
func TestRunKeepAliveSyncsPoolFromDisk(t *testing.T) {
	p := pool.New("")
	// 远期过期 + 签到小时设成一个永不成立的值：本轮只验证池子同步，不打上游。
	a := &auth.Auth{
		UID: "u-keepalive", AccessToken: "at", RefreshToken: "rt",
		ExpiresAt: time.Now().Add(48 * time.Hour).Unix(), Variant: "cn",
	}
	s := New(Config{
		Pool:        p,
		Upstream:    upstream.New(),
		CheckinHour: 25,
		AuthLoader:  func() []*auth.Auth { return []*auth.Auth{a} },
	})
	if len(p.List()) != 0 {
		t.Fatalf("pool should start empty, got %d", len(p.List()))
	}
	s.RunKeepAlive()
	if len(p.List()) != 1 || p.List()[0].UID != "u-keepalive" {
		t.Fatalf("keep-alive must sync the disk credentials into the pool, got %+v", p.List())
	}
	if p.AuthByUID("u-keepalive") == nil {
		t.Error("synced account must be addressable by uid")
	}
}

// 空 loader（宿主还没给出 AuthDir）不能把池子清空。
func TestRunKeepAliveEmptyLoaderKeepsPool(t *testing.T) {
	p := pool.New("")
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: time.Now().Add(48 * time.Hour).Unix()})
	s := New(Config{
		Pool:        p,
		Upstream:    upstream.New(),
		CheckinHour: 25,
		AuthLoader:  func() []*auth.Auth { return nil },
	})
	s.RunKeepAlive()
	if len(p.List()) != 1 {
		t.Fatalf("empty loader must keep the pool intact, got %+v", p.List())
	}
}

// 刷新失败后进入退避窗口，窗口内不再打上游。
func TestRefreshBackoffGate(t *testing.T) {
	s := New(Config{})
	now := time.Now()
	if !s.refreshAllowed("u", now) {
		t.Fatal("fresh account must be allowed")
	}
	s.noteRefreshFailure("u", now)
	if s.refreshAllowed("u", now.Add(time.Minute)) {
		t.Error("inside the backoff window the refresh must be skipped")
	}
	if !s.refreshAllowed("u", now.Add(31*time.Minute)) {
		t.Error("after the first backoff the refresh must be allowed again")
	}
	s.noteRefreshSuccess("u")
	if !s.refreshAllowed("u", now) {
		t.Error("success must clear the backoff")
	}
}

// 池子为空时不能把今天记成已签到（否则要等到明天才真正签到）。
func TestEmptyPoolDoesNotConsumeCheckinDay(t *testing.T) {
	s := New(Config{Pool: pool.New(""), Upstream: upstream.New(), CheckinHour: 0})
	s.maybeRunDailyCheckin()
	if s.lastCheckinDay != 0 {
		t.Fatalf("empty pool must not consume the day marker, got %d", s.lastCheckinDay)
	}
}
