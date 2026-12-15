package userpolicy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func TestRejectLogLimiter(t *testing.T) {
	l := newRejectLogLimiter(time.Minute)
	base := time.Unix(1_000_000, 0)
	if ok, n := l.allow("A", rejectNodeLocal, base); !ok || n != 0 {
		t.Fatalf("首条应输出: ok=%v n=%d", ok, n)
	}
	for i := 1; i <= 3; i++ {
		if ok, _ := l.allow("A", rejectNodeLocal, base.Add(time.Duration(i)*time.Second)); ok {
			t.Fatal("窗口内应被抑制")
		}
	}
	// 不同用户、不同类别互不影响。
	if ok, _ := l.allow("B", rejectNodeLocal, base.Add(time.Second)); !ok {
		t.Fatal("其他用户不应被抑制")
	}
	if ok, _ := l.allow("A", rejectGlobal, base.Add(time.Second)); !ok {
		t.Fatal("其他类别不应被抑制")
	}
	// 窗口结束后恢复输出，并带出抑制次数，随后清零。
	if ok, n := l.allow("A", rejectNodeLocal, base.Add(time.Minute)); !ok || n != 3 {
		t.Fatalf("窗口后应输出并带出抑制次数 3: ok=%v n=%d", ok, n)
	}
	if ok, n := l.allow("A", rejectNodeLocal, base.Add(2*time.Minute)); !ok || n != 0 {
		t.Fatalf("抑制次数应清零: ok=%v n=%d", ok, n)
	}
}

type warnCounter struct {
	log.ContextLogger
	mu    sync.Mutex
	warns []string
}

func (l *warnCounter) WarnContext(_ context.Context, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warns = append(l.warns, fmt.Sprint(args...))
}

// 经 admit 触发拒绝：错误文本保持不变，窗口内重复拒绝只记一条日志且带来源 IP。
func TestAdmitRejectLogThrottled(t *testing.T) {
	m := newTestManager(t, vlessInbound("in", option.VLESSUser{Name: "A", UUID: "u1", InboundUserLimitOptions: limits(1, 0, 0)}))
	logger := &warnCounter{ContextLogger: m.logger}
	m.logger = logger
	ctx := context.Background()
	if _, _, err := m.admit(ctx, metadataOf("in", "A", "1.1.1.1"), nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _, err := m.admit(ctx, metadataOf("in", "A", "2.2.2.2"), nil)
		if err == nil || err.Error() != "connection limit exceeded: node-local limit" {
			t.Fatalf("拒绝错误文本不符: %v", err)
		}
	}
	if len(logger.warns) != 1 || !strings.Contains(logger.warns[0], "from 2.2.2.2") {
		t.Fatalf("应只记一条带来源 IP 的日志: %q", logger.warns)
	}
}

func TestRejectLogLimiterConcurrent(t *testing.T) {
	l := newRejectLogLimiter(time.Hour)
	now := time.Unix(1_000_000, 0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.allow("A", rejectNodeLocal, now); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 1 {
		t.Fatalf("并发下窗口内只应放行一条: %d", allowed)
	}
	if _, n := l.allow("A", rejectNodeLocal, now.Add(time.Hour)); n != 63 {
		t.Fatalf("抑制计数应为 63: %d", n)
	}
}
