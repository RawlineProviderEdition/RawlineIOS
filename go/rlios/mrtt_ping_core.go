//go:build rlios_core && darwin

package rlios

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"RawlineCore/carriers/mrtt"
)

// mrttPingBudget covers the relay's credentials too.
const mrttPingBudget = 45 * time.Second

// mrttPing is MRTT's own measurement (-ping-only): the relay and a handshake with the server, without signing in as the
// device, so a tunnel that runs on the same server stays.
func mrttPing(ctx context.Context, spec CarrierSpec) (int32, error) {
	ctx, cancel := context.WithTimeout(ctx, mrttPingBudget)
	defer cancel()
	spec.SOCKSPort, spec.UDPPort = 1, 1 // nothing listens
	found, ended := make(chan int32, 1), make(chan struct{}, 1)
	carrier := &programCarrier{kind: "mrtt", run: mrtt.Run, args: func(path string) []string { return []string{"-config", path, "-ping-only"} }}
	defer carrier.Close()
	err := carrier.Start(ctx, spec, func(line string) {
		if value, ok := strings.CutPrefix(line, "PING_RESULT|"); ok {
			if ms, err := strconv.ParseInt(value, 10, 32); err == nil && ms >= 0 {
				select {
				case found <- int32(max(ms, 1)):
				default:
				}
			}
		} else if strings.HasPrefix(line, "PING_ERROR|") || strings.HasPrefix(line, "transport stopped") {
			select {
			case ended <- struct{}{}:
			default:
			}
		}
	})
	if err == nil {
		select {
		case ms := <-found:
			return ms, nil
		case <-ended:
			err = errors.New("MRTT: сервер не ответил через TURN")
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	// The client may have ended before its last line was read.
	select {
	case ms := <-found:
		return ms, nil
	case <-time.After(200 * time.Millisecond):
		return 0, err
	}
}
