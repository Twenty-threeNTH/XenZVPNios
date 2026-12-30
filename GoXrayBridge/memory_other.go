//go:build !darwin || !cgo

package xray

func darwinPhysFootprintBytes() (uint64, bool) {
	return 0, false
}
