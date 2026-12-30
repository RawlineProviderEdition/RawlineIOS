"""Readies a RawlineCore that prepare_core_ios.sh prepared for memcheck on Linux (-tags memcheck).

usage: prepare.py <RawlineCore dir>

The transports are then the ones the extension runs, started the way it starts them; and qWDTT's account helper, which
the others that need a TURN relay ask too, can be given one instead of a call service's.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "patches"))
from patch_memory_ios import own_copy, replace  # noqa: E402

core = Path(sys.argv[1]).resolve()
for name in ("carrier_program_core.go", "carrier_vk_core.go", "carrier_more_core.go", "carrier_wdttplus_core.go", "memory_relief.go", "mrtt_ping_core.go"):
    path = core / "rlios" / name
    text = path.read_text(encoding="utf-8")
    before = "//go:build rlios_core && darwin\n"
    assert text.startswith(before), name + " changed"
    path.write_text(text.replace(before, "//go:build memcheck || (rlios_core && darwin)\n", 1), encoding="utf-8", newline="\n")
path = core / "rlios" / "carrier_aivpn_core.go"
text = path.read_text(encoding="utf-8")
before = "//go:build rlios_core && ios && cgo\n"
assert text.startswith(before), "carrier_aivpn_core.go changed"
path.write_text(text.replace(before, "//go:build memcheck_aivpn || (rlios_core && ios && cgo)\n", 1), encoding="utf-8", newline="\n")
(core / "rlios" / "memcheck.go").write_text('''//go:build memcheck

package rlios

import "context"

// NewCarrier is a transport as the tunnel makes it.
func NewCarrier(kind string) (Carrier, error) { return newCarrier(kind) }

// MRTTPing is a ping of an MRTT server the tunnel is connected to, as the app does it.
func MRTTPing(p Profile) (int32, error) {
	run, _, err := buildProbeConfig([]Profile{p}, DefaultSettings(), true)
	if err != nil {
		return 0, err
	}
	return mrttPing(context.Background(), run.Carriers[0])
}

// Relieve watches the memory as the extension does (memory_relief.go).
func Relieve(footprint func() uint64) {
	footprintNow = footprint
	newMemoryRelief(func(int32, string) {})
}
''', encoding="utf-8", newline="\n")

path = core / "carriers" / "dnstun" / "cmd" / "rawline-dnstun" / "slipstream_run_other.go"
package = path.read_text(encoding="utf-8").split("\npackage ", 1)[1].split("\n", 1)[0]
path.write_text("//go:build !ios || !cgo\n\npackage " + package + '''

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

// A child process here: the extension has the same code as a library.
func runSlipstream(args []string) (<-chan struct{}, func(), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	c := exec.Command(filepath.Join(filepath.Dir(exe), "slipstream-client"), args[1:]...)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	started, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // the signal comes when the thread that started it ends
		err := c.Start()
		started <- err
		if err == nil {
			_ = c.Wait()
		}
	}()
	if err := <-started; err != nil {
		return nil, nil, err
	}
	return done, func() { _ = c.Process.Kill() }, nil
}
''', encoding="utf-8", newline="\n")

path = core / "carriers" / "qwdtt" / "turn_account.go"
text = path.read_text(encoding="utf-8")
before = "func (l *accountLeaser) fetch(ctx context.Context, call *accountCall) (turnLease, error) {\n"
assert text.count(before) == 1, "turn_account.go changed"
path.write_text(text.replace(before, before + '''	if MemcheckLease != nil {
		user, pass, urls := MemcheckLease()
		return turnLease{User: user, Pass: pass, URLs: urls}, nil
	}
''') + '''
// MemcheckLease stands in for the call service.
var MemcheckLease func() (user, pass string, urls []string)
''', encoding="utf-8", newline="\n")

# The same transports without the order of their packets (qwdtt/reorder.go), to compare the speed: MEMCHECK_HOLD=1ns.
for name in ("qwdtt", "mrtt", "wdttplus", "freeturn"):
    path = core / "carriers" / name / "reorder.go"
    text = path.read_text(encoding="utf-8")
    assert all(name + " " in text for name in ("reorderHold", "reorderAckHold", "reorderHoldLeast", "reorderHoldMost")) and text.count("import (\n") == 1, "reorder.go changed"
    path.write_text(text.replace("import (\n", 'import (\n\t"os"\n', 1) + """
func init() {
	if hold, err := time.ParseDuration(os.Getenv("MEMCHECK_HOLD")); err == nil {
		reorderHold, reorderAckHold, reorderHoldLeast, reorderHoldMost = hold, hold, hold, hold
	}
}
""", encoding="utf-8", newline="\n")

# And with other receive windows: MEMCHECK_WINDOW=<the first>,<the largest>, in KB.
for name in ("qwdtt", "mrtt", "wdttplus"):
    path = core / "carriers" / name / "netstack_tuning.go"
    text = path.read_text(encoding="utf-8")
    before = "\tfor _, option := range []tcpip.SettableTransportProtocolOption"
    assert text.count(before) == 1 and text.count("import (\n") == 1, "netstack_tuning.go changed"
    path.write_text(text.replace("import (\n", 'import (\n\t"fmt"\n\t"os"\n', 1).replace(before, """\tvar first, most int
	if n, _ := fmt.Sscanf(os.Getenv("MEMCHECK_WINDOW"), "%d,%d", &first, &most); n == 2 {
		receive.Default, receive.Max = first<<10, most<<10
	}
""" + before, 1), encoding="utf-8", newline="\n")

# What a CSQTT client says goes to the bridge alone, which keeps only what it understands.
path = core / "carriers" / "qwdtt" / "csqtt_bridge.go"
text = path.read_text(encoding="utf-8")
before = "command.Stdout, command.Stderr = writer, writer\n"
assert text.count(before) == 1, "csqtt_bridge.go changed"
path.write_text(text.replace(before, "said := io.MultiWriter(writer, MemcheckOutput)\n\tcommand.Stdout, command.Stderr = said, said\n")
                + "\n// MemcheckOutput gets what the CSQTT client prints.\nvar MemcheckOutput io.Writer = io.Discard\n",
                encoding="utf-8", newline="\n")

# The desktop's captcha browser (chromedp) is not in the iOS build, and its tables alone are megabytes.
qwdtt = core / "carriers" / "qwdtt"
for name in ("captcha_desktop.go", "captcha_auto.go", "captcha_wdttplus.go"):
    replace(qwdtt / name, "//go:build !ios\n", "//go:build !ios && !memcheck\n")
replace(qwdtt / "captcha_ios.go", "//go:build ios\n", "//go:build ios || memcheck\n")
(qwdtt / "captcha_ios.go").rename(qwdtt / "captcha_app_side.go")  # the old name alone means iOS

# wireguard-go as it is on iOS: on Linux it reads 128 packets at once, into 64 KB for each, where iOS has one of 1700 bytes.
# FreeTurn's AmneziaWG is a copy of it with the same sizes.
for module in ("github.com/amnezia-vpn/amneziawg-go/v3", "golang.zx2c4.com/wireguard"):
    wireguard = own_copy(core, module)
    ios = (wireguard / "device" / "queueconstants_ios.go").read_text(encoding="utf-8")
    default = wireguard / "device" / "queueconstants_default.go"
    head = default.read_text(encoding="utf-8").split("package device", 1)[0]
    assert "MaxSegmentSize = 1700" in ios and "//go:build" in head, module + " changed"
    default.write_text(head + "package device" + ios.split("package device", 1)[1], encoding="utf-8", newline="\n")
# sing's own WireGuard, which is also how the check's traffic comes in: on Linux it reads into sixteen buffers of 64 KB,
# and iOS has none of that code.
batches = own_copy(core, "github.com/sagernet/sing-wireguard") / "udp"
(batches / "batch_linux.go").unlink()
replace(batches / "batch_stub.go", "//go:build !linux\n\n", "")
bind = wireguard / "conn" / "bind_std.go"
replace(bind, 'runtime.GOOS == "linux" || runtime.GOOS == "android"', 'runtime.GOOS == "android"', 5)
features = wireguard / "conn" / "features_linux.go"
replace(features, "\trc, err := conn.SyscallConn()\n", "\tif conn != nil {\n\t\treturn false, false\n\t}\n\trc, err := conn.SyscallConn()\n")
control = wireguard / "conn" / "controlfns_linux.go"
text = control.read_text(encoding="utf-8")
assert text.count("unix.UDP_GRO, 1") == 1, "wireguard-go's UDP_GRO changed"
control.write_text(text.replace("unix.UDP_GRO, 1", "unix.UDP_GRO, 0"), encoding="utf-8", newline="\n")
