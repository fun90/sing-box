package route

import (
	"github.com/sagernet/sing-box/common/userpolicy"
	"github.com/sagernet/sing/service"
)

// userPolicy 返回 Box 注册的用户策略管理器（fork 扩展）。按需从 ctx 取，
// 避免改动上游 Router 结构体；未注册时返回 nil，其方法直接放行。
func (r *Router) userPolicy() *userpolicy.Manager {
	return service.FromContext[*userpolicy.Manager](r.ctx)
}
