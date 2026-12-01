package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Kind 是扫描目标的形态。
type Kind int

// 目标形态。
const (
	KindIP Kind = iota
	KindCIDR
	KindDomain
)

// maxExpand 是单次展开的硬保护，避免误输入巨型 CIDR 时直接吃光内存。
const maxExpand = 1 << 20

// Spec 是一条解析后的扫描目标。
type Spec struct {
	Kind   Kind
	Raw    string
	Addr   netip.Addr
	Prefix netip.Prefix
}

func (s Spec) String() string { return s.Raw }

var domainRe = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$`)

// ParseSpecs 解析多行输入，支持逗号/空白分隔，忽略空行与 # 开头的注释。
// 返回已解析的目标（可能部分成功）与无法识别项的汇总错误。
func ParseSpecs(text string) ([]Spec, error) {
	var specs []Spec
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, f := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			s, err := parseOne(f)
			if err != nil {
				bad = append(bad, err.Error())
				continue
			}
			specs = append(specs, s)
		}
	}
	if len(bad) > 0 {
		return specs, fmt.Errorf("%s", strings.Join(bad, "; "))
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("没有可扫描的目标")
	}
	return specs, nil
}

func parseOne(field string) (Spec, error) {
	if addr, err := netip.ParseAddr(field); err == nil {
		if !addr.Is4() {
			return Spec{}, fmt.Errorf("%s: v1 仅支持 IPv4", field)
		}
		return Spec{Kind: KindIP, Raw: field, Addr: addr}, nil
	}
	if p, err := netip.ParsePrefix(field); err == nil {
		if !p.Addr().Is4() {
			return Spec{}, fmt.Errorf("%s: v1 仅支持 IPv4", field)
		}
		p = p.Masked()
		return Spec{Kind: KindCIDR, Raw: field, Prefix: p}, nil
	}
	if domainRe.MatchString(field) {
		return Spec{Kind: KindDomain, Raw: strings.ToLower(field)}, nil
	}
	return Spec{}, fmt.Errorf("%s: 既不是 IPv4、CIDR，也不是域名", field)
}

// Size 返回该目标展开后的 IP 数。CIDR 会剔除网络地址与广播地址（/31、/32 除外）。
func (s Spec) Size() uint64 {
	switch s.Kind {
	case KindIP, KindDomain:
		return 1
	default:
		hostBits := s.Prefix.Addr().BitLen() - s.Prefix.Bits()
		switch {
		case hostBits == 0:
			return 1
		case hostBits == 1:
			return 2
		default:
			return (uint64(1) << hostBits) - 2
		}
	}
}

// TotalSize 汇总所有目标展开后的 IP 数。
func TotalSize(specs []Spec) uint64 {
	var total uint64
	for _, s := range specs {
		total += s.Size()
	}
	return total
}

// Expand 展开为 IP 列表；域名目标返回 nil（需先解析 DNS）。
func (s Spec) Expand() []netip.Addr {
	switch s.Kind {
	case KindIP:
		return []netip.Addr{s.Addr}
	case KindDomain:
		return nil
	default:
		hostBits := s.Prefix.Addr().BitLen() - s.Prefix.Bits()
		addr := s.Prefix.Addr()
		out := make([]netip.Addr, 0, s.Size())
		for len(out) < maxExpand {
			last := !s.Prefix.Contains(addr.Next())
			isNetwork := hostBits >= 2 && addr == s.Prefix.Addr()
			if !isNetwork && !(hostBits >= 2 && last) {
				out = append(out, addr)
			}
			if last {
				break
			}
			addr = addr.Next()
		}
		return out
	}
}

// Dedupe 保序去重 IP，用于合并多个重叠目标。
func Dedupe(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]bool, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

// Domains 返回输入中直接给出的域名（去重排序）。
func Domains(specs []Spec) []string {
	seen := make(map[string]bool)
	var out []string
	for _, s := range specs {
		if s.Kind != KindDomain || seen[s.Raw] {
			continue
		}
		seen[s.Raw] = true
		out = append(out, s.Raw)
	}
	sort.Strings(out)
	return out
}

// ResolveDomains 把域名解析成 IPv4 地址，按域名分组返回，并报告解析失败的域名。
func ResolveDomains(ctx context.Context, domains []string) (map[string][]netip.Addr, []string) {
	out := make(map[string][]netip.Addr, len(domains))
	var failed []string
	for _, d := range domains {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", d)
		if err != nil || len(ips) == 0 {
			failed = append(failed, d)
			continue
		}
		out[d] = Dedupe(ips)
	}
	return out, failed
}
