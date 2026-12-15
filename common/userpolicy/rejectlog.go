package userpolicy

import (
	"sync"
	"time"
)

// rejectLogInterval 是同一 (用户, 拒绝类别) 的拒绝日志最小间隔。被拒客户端会持续重连，
// 不限频时每条流都会写一行 warn，日志量随重试频率线性增长。
const rejectLogInterval = time.Minute

type rejectLogKey struct {
	user     string
	category string
}

type rejectLogState struct {
	last       time.Time
	suppressed int
}

// rejectLogLimiter 对拒绝日志按 (用户, 类别) 限频。类别必须是固定枚举（不含数值或 IP），
// 因此表项数受用户数约束，无需淘汰。窗口内只记录首条的来源 IP，其余仅计入抑制次数。
type rejectLogLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	states   map[rejectLogKey]*rejectLogState
}

func newRejectLogLimiter(interval time.Duration) *rejectLogLimiter {
	return &rejectLogLimiter{interval: interval, states: make(map[rejectLogKey]*rejectLogState)}
}

// allow 判断此次拒绝是否应输出日志；允许时返回上一窗口内被抑制的条数并清零。
func (l *rejectLogLimiter) allow(user, category string, now time.Time) (bool, int) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	key := rejectLogKey{user, category}
	state := l.states[key]
	if state == nil {
		l.states[key] = &rejectLogState{last: now}
		return true, 0
	}
	if now.Sub(state.last) < l.interval {
		state.suppressed++
		return false, 0
	}
	suppressed := state.suppressed
	state.last, state.suppressed = now, 0
	return true, suppressed
}
