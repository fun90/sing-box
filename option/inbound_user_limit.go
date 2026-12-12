package option

// InboundUserLimitOptions 是入站用户的限制字段（fork 扩展），嵌入各协议的用户结构。
// 由 common/userpolicy 按 (入站 tag, 用户名) 统一构建并在路由入口执行，
// 设置了任一限制的用户必须有非空且在本入站内唯一的 name。
type InboundUserLimitOptions struct {
	// DownloadMbps / UploadMbps 是该用户在本入站的下载 / 上传限速，所有并发连接共享，<=0 表示不限速。
	DownloadMbps float64 `json:"download_mbps,omitempty"`
	UploadMbps   float64 `json:"upload_mbps,omitempty"`
	// MaxIPs 限制该用户在本入站同时活跃的不同客户端 IP 数，同一 IP 的多条连接共享一个名额，<=0 表示不限制。
	MaxIPs int `json:"max_ips,omitempty"`
	// MaxConnections 限制该用户在本入站的活跃连接总数（含 mux 子流），<=0 表示不限制。
	MaxConnections int `json:"max_connections,omitempty"`
}

// IsEmpty 报告是否未设置任何限制。
func (o InboundUserLimitOptions) IsEmpty() bool {
	return o.DownloadMbps <= 0 && o.UploadMbps <= 0 && o.MaxIPs <= 0 && o.MaxConnections <= 0
}
