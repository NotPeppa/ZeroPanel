//go:build !linux

package gateway

func applyProcessConstraints() error {
	return nil
}
