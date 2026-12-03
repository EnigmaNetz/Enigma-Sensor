//go:build darwin

package zeekruntime

// darwinRoot is where macOS installs keep Zeek. The sensor ships no Zeek
// bundle for macOS, so it runs this one with the inherited environment.
const darwinRoot = "/opt/zeek"

// Resolve returns /opt/zeek/bin/zeek with the inherited environment. It does
// not check the file exists; running it reports that.
func Resolve() (Runtime, error) {
	return Runtime{Bin: darwinRoot + "/bin/zeek", Root: darwinRoot}, nil
}
