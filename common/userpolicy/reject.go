package userpolicy

import (
	"net"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// rejectedPacketHoldDuration 是被拒 UDP 会话的黑洞保持时长：期间静默丢弃数据报
// 而不销毁 NAT 表项，避免被拒客户端每个数据报都触发会话重建、检查与日志。
const rejectedPacketHoldDuration = 30 * time.Second

// rejectConnection 静默关闭被拒的流连接：不经 N.CloseOnHandshakeFailure，
// 以免 hysteria / hysteria2 / anytls 等实现了 HandshakeFailure 的连接向客户端
// 回写可被指纹识别的协议级响应。
func rejectConnection(conn net.Conn, onClose N.CloseHandlerFunc, err error) {
	if tcpConn, isTCPConn := conn.(interface{ SetLinger(sec int) error }); isTCPConn {
		_ = tcpConn.SetLinger(0)
	}
	_ = conn.Close()
	if onClose != nil {
		onClose(err)
	}
}

// holdRejectedPacketConn 把被拒的包连接当作黑洞：持续读取并丢弃数据报直到
// 保持时长结束，再关闭并触发 onClose。
func holdRejectedPacketConn(conn N.PacketConn, onClose N.CloseHandlerFunc, err error) {
	timer := time.AfterFunc(rejectedPacketHoldDuration, func() {
		_ = conn.Close()
	})
	buffer := buf.NewPacket()
	for {
		buffer.Reset()
		_, readErr := conn.ReadPacket(buffer)
		if readErr != nil {
			break
		}
	}
	buffer.Release()
	timer.Stop()
	_ = conn.Close()
	if onClose != nil {
		onClose(err)
	}
}
