// Package userpolicy 集中实现入站用户的限速、单节点连接限制与跨节点配额（fork 扩展）。
//
// 设计目标是尽量不侵入上游：协议实现无需改动，策略按 (入站 tag, 用户名) 在
// box.New 中一次性构建，运行时只读；上游仅保留两个接入点：
//
//   - Router 入口（RouteConnectionEx / RoutePacketConnectionEx）调用 Admit*：
//     先查跨节点配额，再占用单节点连接 / IP 名额，放行时把限速策略写入 ctx。
//   - ConnectionManager 在开始转发前调用 WrapConn / WrapPacketConn，按 ctx 中的
//     策略包装限速（与转发同一位置，不影响嗅探与握手）。
//
// 身份依赖上游各入站写入的 metadata.Inbound 与 metadata.User（仅 name 非空时写入），
// 因此设置了任一限制的用户必须有在本入站内唯一的非空 name，否则启动报错。
package userpolicy

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/accountquota"
	"github.com/sagernet/sing-box/common/connlimit"
	"github.com/sagernet/sing-box/common/ratelimit"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type policy struct {
	rate *ratelimit.Limiters
	conn *connlimit.Limiter
}

type rateContextKey struct{}

// Manager 持有全部用户策略与跨节点配额表，作为 Box 级生命周期服务注册。
// nil Manager 的所有方法均直接放行。
type Manager struct {
	logger log.ContextLogger
	// policies: 入站 tag → 用户名 → 策略；构建后只读，无需加锁。
	policies  map[string]map[string]*policy
	guard     *accountquota.Guard
	rejectLog *rejectLogLimiter
}

// 拒绝类别，用作拒绝日志限频的键，必须是固定枚举。
const (
	rejectGlobal    = "global"
	rejectNodeLocal = "node-local limit"
)

var _ adapter.LifecycleService = (*Manager)(nil)

// NewManager 从入站配置构建策略表。配额表 Guard 始终创建：即使本节点没有
// 本地限制，中心下发的跨节点配额仍对全部具名用户生效。
func NewManager(logger log.ContextLogger, inbounds []option.Inbound) (*Manager, error) {
	policies := make(map[string]map[string]*policy)
	for index, inbound := range inbounds {
		tag, users := inboundUsers(index, inbound)
		inboundPolicies, err := buildPolicies(users)
		if err != nil {
			return nil, E.Cause(err, "inbound[", tag, "]")
		}
		if len(inboundPolicies) > 0 {
			policies[tag] = inboundPolicies
		}
	}
	return &Manager{
		logger:    logger,
		policies:  policies,
		guard:     accountquota.NewGuard("", logger),
		rejectLog: newRejectLogLimiter(rejectLogInterval),
	}, nil
}

func buildPolicies(users []userLimit) (map[string]*policy, error) {
	nameCount := make(map[string]int, len(users))
	for _, user := range users {
		nameCount[user.name]++
	}
	var policies map[string]*policy
	for _, user := range users {
		if user.limits.IsEmpty() {
			continue
		}
		if user.name == "" {
			return nil, E.New("limited user requires a name")
		}
		// 同名用户共享同一个 metadata.User，无法区分，只能拒绝。
		if nameCount[user.name] > 1 {
			return nil, E.New("duplicate name for limited user: ", user.name)
		}
		if policies == nil {
			policies = make(map[string]*policy)
		}
		policies[user.name] = &policy{
			rate: ratelimit.NewLimiters(user.limits.DownloadMbps, user.limits.UploadMbps),
			conn: connlimit.New(user.limits.MaxIPs, user.limits.MaxConnections),
		}
	}
	return policies, nil
}

func (m *Manager) Name() string {
	return "user policy"
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return m.guard.Start(stage, scope)
}

// AdmitConnection 在路由入口检查流连接。放行时返回携带限速策略的 ctx 与追加了
// 名额归还的 onClose；拒绝时静默关闭连接（不回写协议级错误，避免被指纹识别）并返回 false。
func (m *Manager) AdmitConnection(ctx context.Context, conn net.Conn, metadata *adapter.InboundContext, onClose N.CloseHandlerFunc) (context.Context, N.CloseHandlerFunc, bool) {
	ctx, onClose, err := m.admit(ctx, metadata, onClose)
	if err != nil {
		rejectConnection(conn, onClose, err)
		return ctx, onClose, false
	}
	return ctx, onClose, true
}

// AdmitPacketConnection 在路由入口检查包连接。拒绝时把连接作为黑洞保持一段时间，
// 避免被拒客户端的每个数据报都触发会话重建与重复检查。
func (m *Manager) AdmitPacketConnection(ctx context.Context, conn N.PacketConn, metadata *adapter.InboundContext, onClose N.CloseHandlerFunc) (context.Context, N.CloseHandlerFunc, bool) {
	ctx, onClose, err := m.admit(ctx, metadata, onClose)
	if err != nil {
		go holdRejectedPacketConn(conn, onClose, err)
		return ctx, onClose, false
	}
	return ctx, onClose, true
}

func (m *Manager) admit(ctx context.Context, metadata *adapter.InboundContext, onClose N.CloseHandlerFunc) (context.Context, N.CloseHandlerFunc, error) {
	if m == nil || metadata.User == "" {
		return ctx, onClose, nil
	}
	if blocked, reason := m.guard.Blocked(metadata.User); blocked {
		return ctx, onClose, m.reject(ctx, metadata, rejectGlobal, reason)
	}
	userPolicy := m.policies[metadata.Inbound][metadata.User]
	if userPolicy == nil {
		return ctx, onClose, nil
	}
	if limiter := userPolicy.conn; limiter != nil {
		ip := metadata.Source.AddrString()
		if !limiter.Acquire(ip) {
			return ctx, onClose, m.reject(ctx, metadata, rejectNodeLocal, "")
		}
		onClose = N.AppendClose(onClose, N.OnceClose(func(error) {
			limiter.Release(ip)
		}))
	}
	if userPolicy.rate != nil {
		ctx = context.WithValue(ctx, rateContextKey{}, userPolicy.rate)
	}
	return ctx, onClose, nil
}

// reject 生成拒绝错误，并按 (用户, 类别) 限频输出 warn 日志；detail 是可变的补充说明。
func (m *Manager) reject(ctx context.Context, metadata *adapter.InboundContext, category string, detail string) error {
	reason := category
	if detail != "" {
		reason += " " + detail
	}
	if ok, suppressed := m.rejectLog.allow(metadata.User, category, time.Now()); ok {
		if suppressed > 0 {
			m.logger.WarnContext(ctx, "[", metadata.User, "] connection rejected: ", reason, " from ", metadata.Source.AddrString(),
				" (", suppressed, " similar rejections suppressed since last report)")
		} else {
			m.logger.WarnContext(ctx, "[", metadata.User, "] connection rejected: ", reason, " from ", metadata.Source.AddrString())
		}
	}
	return E.New("connection limit exceeded: ", reason)
}

// WrapConn 按 ctx 中的用户限速策略包装流连接；无策略时原样返回。
func WrapConn(ctx context.Context, conn net.Conn) net.Conn {
	if limiters, loaded := ctx.Value(rateContextKey{}).(*ratelimit.Limiters); loaded {
		return ratelimit.WrapConn(ctx, conn, limiters.Upload, limiters.Download)
	}
	return conn
}

// WrapPacketConn 按 ctx 中的用户限速策略包装包连接；无策略时原样返回。
func WrapPacketConn(ctx context.Context, conn N.PacketConn) N.PacketConn {
	if limiters, loaded := ctx.Value(rateContextKey{}).(*ratelimit.Limiters); loaded {
		return ratelimit.WrapPacketConn(ctx, conn, limiters.Upload, limiters.Download)
	}
	return conn
}
