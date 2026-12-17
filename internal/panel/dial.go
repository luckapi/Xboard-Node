package panel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

type panelDialFunc func(context.Context, string, string) (net.Conn, error)

type panelDialer struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   panelDialFunc
	v4Wait time.Duration
}

var dialPanel = panelDialer{
	lookup: net.DefaultResolver.LookupNetIP,
	dial:   (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	v4Wait: 1500 * time.Millisecond,
}.dialContext

func (d panelDialer) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || network != "tcp" {
		return d.dial(ctx, network, address)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.dial(ctx, network, address)
	}
	addrs, err := d.lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.Addr
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, &net.DNSError{Err: "no IP addresses", Name: host}
	}
	if len(v4) == 0 {
		return d.dialAddresses(ctx, "tcp6", port, v6)
	}
	if len(v6) == 0 {
		return d.dialAddresses(ctx, "tcp4", port, v4)
	}

	// Limit the IPv4 head start only on dual-stack hosts so IPv6 remains usable.
	v4Ctx, cancel := context.WithTimeout(ctx, d.v4Wait)
	conn, v4Err := d.dialAddresses(v4Ctx, "tcp4", port, v4)
	cancel()
	if v4Err == nil {
		return conn, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, v6Err := d.dialAddresses(ctx, "tcp6", port, v6)
	if v6Err == nil {
		return conn, nil
	}
	return nil, errors.Join(v4Err, v6Err)
}

func (d panelDialer) dialAddresses(ctx context.Context, network, port string, addrs []netip.Addr) (net.Conn, error) {
	var errs []error
	for _, addr := range addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := d.dial(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
