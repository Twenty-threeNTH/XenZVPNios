//go:build !darwin

package xray

func findTunnelFileDescriptor() int32 {
	return -1
}
