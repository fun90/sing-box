package userpolicy

import (
	"github.com/sagernet/sing-box/option"
	F "github.com/sagernet/sing/common/format"
)

// userLimit 是从协议配置中提取出的单个用户限制。
type userLimit struct {
	name   string
	limits option.InboundUserLimitOptions
}

// inboundUsers 从入站配置中提取全部用户（含未设限制的，用于重名校验），返回入站 tag 与用户列表。
// 协议类型的感知集中在这里，协议实现本身无需改动。tag 规则与 box.New 一致：
// 未设置 tag 时使用入站下标。
func inboundUsers(index int, inbound option.Inbound) (string, []userLimit) {
	tag := inbound.Tag
	if tag == "" {
		tag = F.ToString(index)
	}
	var users []userLimit
	switch options := inbound.Options.(type) {
	case *option.VLESSInboundOptions:
		users = collect(options.Users, func(it option.VLESSUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.VMessInboundOptions:
		users = collect(options.Users, func(it option.VMessUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.TrojanInboundOptions:
		users = collect(options.Users, func(it option.TrojanUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.HysteriaInboundOptions:
		users = collect(options.Users, func(it option.HysteriaUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.Hysteria2InboundOptions:
		users = collect(options.Users, func(it option.Hysteria2User) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.TUICInboundOptions:
		users = collect(options.Users, func(it option.TUICUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.ShadowsocksInboundOptions:
		users = collect(options.Users, func(it option.ShadowsocksUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.ShadowTLSInboundOptions:
		users = collect(options.Users, func(it option.ShadowTLSUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.AnyTLSInboundOptions:
		users = collect(options.Users, func(it option.AnyTLSUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	case *option.SnellInboundOptions:
		users = collect(options.Users, func(it option.SnellUser) userLimit { return userLimit{it.Name, it.InboundUserLimitOptions} })
	}
	return tag, users
}

func collect[T any](list []T, convert func(T) userLimit) []userLimit {
	users := make([]userLimit, 0, len(list))
	for _, it := range list {
		users = append(users, convert(it))
	}
	return users
}
