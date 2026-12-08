package platform

// The post-up hook runs after Mihomo starts handling packets. Both launchers
// give it a fresh session directory; no path or profile value enters the shell.
const MihomoReadyFile = "core.ready"

func MihomoArgs(dir, config string) []string {
	return []string{"-d", dir, "-f", config, "-post-up", "type nul > " + MihomoReadyFile}
}
