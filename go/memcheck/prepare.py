"""Readies a RawlineCore that prepare_core_ios.sh prepared for memcheck on Linux (-tags memcheck).

usage: prepare.py <RawlineCore dir>

The transports are then the ones the extension runs, started the way it starts them; and qWDTT's account helper, which
the others that need a TURN relay ask too, can be given one instead of a call service's.
"""
import sys
from pathlib import Path

core = Path(sys.argv[1])
for name in ("carrier_program_core.go", "carrier_vk_core.go", "carrier_more_core.go", "carrier_wdttplus_core.go"):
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

// NewCarrier is a transport as the tunnel makes it.
func NewCarrier(kind string) (Carrier, error) { return newCarrier(kind) }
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

# What a CSQTT client says goes to the bridge alone, which keeps only what it understands.
path = core / "carriers" / "qwdtt" / "csqtt_bridge.go"
text = path.read_text(encoding="utf-8")
before = "command.Stdout, command.Stderr = writer, writer\n"
assert text.count(before) == 1, "csqtt_bridge.go changed"
path.write_text(text.replace(before, "said := io.MultiWriter(writer, MemcheckOutput)\n\tcommand.Stdout, command.Stderr = said, said\n")
                + "\n// MemcheckOutput gets what the CSQTT client prints.\nvar MemcheckOutput io.Writer = io.Discard\n",
                encoding="utf-8", newline="\n")
