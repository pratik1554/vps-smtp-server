//go:build !unix

package disk

// Usage is not implemented on this platform; the binaries only run on Linux.
// Returning zero usage keeps local development builds working.
func Stat(path string) (Usage, error) {
	return Usage{Path: path}, nil
}
