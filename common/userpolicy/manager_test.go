package userpolicy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/accountquota"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func newTestManager(t *testing.T, inbounds ...option.Inbound) *Manager {
	t.Helper()
	// 指向不存在的配额表，保证 fail-open 且不读取宿主机上的真实文件。
	t.Setenv(accountquota.EnvPath, filepath.Join(t.TempDir(), "missing.json"))
	m, err := NewManager(log.NewNOPFactory().Logger(), inbounds)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func vlessInbound(tag string, users ...option.VLESSUser) option.Inbound {
	return option.Inbound{Type: "vless", Tag: tag, Options: &option.VLESSInboundOptions{Users: users}}
}

func limits(maxIPs, maxConnections int, downloadMbps float64) option.InboundUserLimitOptions {
	return option.InboundUserLimitOptions{MaxIPs: maxIPs, MaxConnections: maxConnections, DownloadMbps: downloadMbps}
}

func metadataOf(inbound, user, source string) *adapter.InboundContext {
	return &adapter.InboundContext{Inbound: inbound, User: user, Source: M.ParseSocksaddrHostPort(source, 1000)}
}

type countClose struct{ count int }

func (c *countClose) handler() N.CloseHandlerFunc {
	return func(error) { c.count++ }
}

func TestBuildPoliciesValidation(t *testing.T) {
	t.Setenv(accountquota.EnvPath, filepath.Join(t.TempDir(), "missing.json"))
	logger := log.NewNOPFactory().Logger()
	_, err := NewManager(logger, []option.Inbound{vlessInbound("in", option.VLESSUser{UUID: "u1", InboundUserLimitOptions: limits(1, 0, 0)})})
	if err == nil {
		t.Fatal("有限制但无 name 的用户应报错")
	}
	_, err = NewManager(logger, []option.Inbound{vlessInbound("in",
		option.VLESSUser{Name: "A", UUID: "u1", InboundUserLimitOptions: limits(1, 0, 0)},
		option.VLESSUser{Name: "A", UUID: "u2"},
	)})
	if err == nil {
		t.Fatal("与受限用户同名的用户应报错")
	}
	_, err = NewManager(logger, []option.Inbound{vlessInbound("in",
		option.VLESSUser{Name: "A", UUID: "u1"},
		option.VLESSUser{Name: "A", UUID: "u2"},
		option.VLESSUser{UUID: "u3"},
	)})
	if err != nil {
		t.Fatal("无限制用户的同名或匿名不应报错: ", err)
	}
}

func TestInboundUsersDefaultTagAndTypes(t *testing.T) {
	inbounds := []option.Inbound{
		{Type: "hysteria2", Options: &option.Hysteria2InboundOptions{Users: []option.Hysteria2User{{Name: "H", InboundUserLimitOptions: limits(0, 1, 0)}}}},
		{Type: "anytls", Tag: "any", Options: &option.AnyTLSInboundOptions{Users: []option.AnyTLSUser{{Name: "T", InboundUserLimitOptions: limits(0, 0, 5)}}}},
		{Type: "direct", Tag: "d", Options: &option.DirectInboundOptions{}},
	}
	m := newTestManager(t, inbounds...)
	if m.policies["0"]["H"] == nil || m.policies["0"]["H"].conn == nil {
		t.Fatal("未设置 tag 的入站应按下标建表")
	}
	if p := m.policies["any"]["T"]; p == nil || p.rate == nil || p.conn != nil {
		t.Fatal("anytls 用户限速策略缺失或多余")
	}
	if _, ok := m.policies["d"]; ok {
		t.Fatal("无用户的入站不应建表")
	}
}

func TestAdmitPassthrough(t *testing.T) {
	var nilManager *Manager
	ctx := context.Background()
	gotCtx, _, err := nilManager.admit(ctx, metadataOf("in", "A", "1.1.1.1"), nil)
	if err != nil || gotCtx != ctx {
		t.Fatal("nil Manager 应直接放行")
	}
	m := newTestManager(t, vlessInbound("in", option.VLESSUser{Name: "A", UUID: "u1", InboundUserLimitOptions: limits(0, 1, 0)}))
	for _, metadata := range []*adapter.InboundContext{metadataOf("in", "", "1.1.1.1"), metadataOf("other", "A", "1.1.1.1"), metadataOf("in", "B", "1.1.1.1")} {
		gotCtx, _, err = m.admit(ctx, metadata, nil)
		if err != nil || gotCtx != ctx {
			t.Fatal("匿名、其他入站或无策略用户应直接放行: ", metadata.Inbound, metadata.User)
		}
	}
	var conn net.Conn = &net.TCPConn{}
	if WrapConn(ctx, conn) != conn {
		t.Fatal("无限速策略时应返回原连接")
	}
}

func TestAdmitConnectionLimitAndRelease(t *testing.T) {
	m := newTestManager(t, vlessInbound("in", option.VLESSUser{Name: "A", UUID: "u1", InboundUserLimitOptions: limits(1, 2, 0)}))
	ctx := context.Background()
	var closes countClose
	_, first, err := m.admit(ctx, metadataOf("in", "A", "1.1.1.1"), closes.handler())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.admit(ctx, metadataOf("in", "A", "2.2.2.2"), nil); err == nil {
		t.Fatal("超过 max_ips 应拒绝")
	}
	_, second, err := m.admit(ctx, metadataOf("in", "A", "1.1.1.1"), nil)
	if err != nil {
		t.Fatal("同 IP 第二条连接应放行")
	}
	if _, _, err = m.admit(ctx, metadataOf("in", "A", "1.1.1.1"), nil); err == nil {
		t.Fatal("超过 max_connections 应拒绝")
	}
	first(nil)
	first(nil) // 重复回调只归还一次
	if closes.count != 2 {
		t.Fatal("应透传原 onClose")
	}
	second(nil)
	if _, _, err = m.admit(ctx, metadataOf("in", "A", "2.2.2.2"), nil); err != nil {
		t.Fatal("名额全部归还后新 IP 应放行: ", err)
	}
}

func TestAdmitRateLimitContext(t *testing.T) {
	m := newTestManager(t, vlessInbound("in", option.VLESSUser{Name: "A", UUID: "u1", InboundUserLimitOptions: limits(0, 0, 8)}))
	ctx, _, err := m.admit(context.Background(), metadataOf("in", "A", "1.1.1.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var conn net.Conn = &net.TCPConn{}
	if WrapConn(ctx, conn) == conn {
		t.Fatal("有限速策略时应包装连接")
	}
}

func TestAdmitGlobalQuota(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "quota.json")
	content := `{"schemaVersion":1,"generatedAtEpochSeconds":` + strconv.FormatInt(time.Now().Unix(), 10) +
		`,"ttlSeconds":60,"blockedAccounts":{"A":{"reason":"ips","total":5,"limit":3}}}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(accountquota.EnvPath, path)
	m, err := NewManager(log.NewNOPFactory().Logger(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.admit(context.Background(), metadataOf("any", "A", "1.1.1.1"), nil); err == nil {
		t.Fatal("被中心拉黑的账户在任意入站都应拒绝")
	}
	if _, _, err = m.admit(context.Background(), metadataOf("any", "B", "1.1.1.1"), nil); err != nil {
		t.Fatal("未拉黑账户应放行")
	}
}

// 覆盖全部支持的协议，防止上游用户结构变化后策略静默失效。
func TestInboundUsersAllProtocols(t *testing.T) {
	l := limits(1, 0, 0)
	cases := map[string]any{
		"vless":       &option.VLESSInboundOptions{Users: []option.VLESSUser{{Name: "U", InboundUserLimitOptions: l}}},
		"vmess":       &option.VMessInboundOptions{Users: []option.VMessUser{{Name: "U", InboundUserLimitOptions: l}}},
		"trojan":      &option.TrojanInboundOptions{Users: []option.TrojanUser{{Name: "U", InboundUserLimitOptions: l}}},
		"hysteria":    &option.HysteriaInboundOptions{Users: []option.HysteriaUser{{Name: "U", InboundUserLimitOptions: l}}},
		"hysteria2":   &option.Hysteria2InboundOptions{Users: []option.Hysteria2User{{Name: "U", InboundUserLimitOptions: l}}},
		"tuic":        &option.TUICInboundOptions{Users: []option.TUICUser{{Name: "U", InboundUserLimitOptions: l}}},
		"shadowsocks": &option.ShadowsocksInboundOptions{Users: []option.ShadowsocksUser{{Name: "U", InboundUserLimitOptions: l}}},
		"shadowtls":   &option.ShadowTLSInboundOptions{Users: []option.ShadowTLSUser{{Name: "U", InboundUserLimitOptions: l}}},
		"anytls":      &option.AnyTLSInboundOptions{Users: []option.AnyTLSUser{{Name: "U", InboundUserLimitOptions: l}}},
		"snell":       snellOptions(l),
	}
	for inboundType, options := range cases {
		tag, users := inboundUsers(0, option.Inbound{Type: inboundType, Tag: inboundType, Options: options})
		if tag != inboundType || len(users) != 1 || users[0].name != "U" || users[0].limits != l {
			t.Fatal("协议用户提取失败: ", inboundType)
		}
	}
}

func snellOptions(l option.InboundUserLimitOptions) *option.SnellInboundOptions {
	options := &option.SnellInboundOptions{}
	options.Users = []option.SnellUser{{Name: "U", InboundUserLimitOptions: l}}
	return options
}
