package probe_test

import (
	"net/netip"
	"testing"

	"github.com/G1oow/Reality-ONE/internal/probe"
)

func TestParseSpecsMixedInput(t *testing.T) {
	specs, err := probe.ParseSpecs(`
# 注释行
1.2.3.4
10.0.0.0/30
Example.COM
1.2.3.5, 10.0.0.4
`)
	if err != nil {
		t.Fatalf("解析不应报错: %v", err)
	}
	if len(specs) != 5 {
		t.Fatalf("应解析出 5 个目标，实际 %d: %+v", len(specs), specs)
	}
	if specs[2].Kind != probe.KindDomain || specs[2].Raw != "example.com" {
		t.Fatalf("域名应统一小写，实际 %+v", specs[2])
	}
}

func TestParseSpecsRejectsIPv6AndGarbage(t *testing.T) {
	if _, err := probe.ParseSpecs("[2001:db8::1]/64"); err == nil {
		t.Fatal("IPv6 应被拒绝")
	}
	specs, err := probe.ParseSpecs("1.2.3.4\nnot a host!")
	if err == nil {
		t.Fatal("非法项应报错")
	}
	if len(specs) != 1 {
		t.Fatalf("合法项仍应解析出来，实际 %d", len(specs))
	}
}

func TestSpecSizeAndExpand(t *testing.T) {
	specs, err := probe.ParseSpecs("10.0.0.0/30")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if got := specs[0].Size(); got != 2 {
		t.Fatalf("/30 应剩 2 个可用地址，实际 %d", got)
	}
	got := specs[0].Expand()
	want := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	if len(got) != len(want) {
		t.Fatalf("展开数量应为 %d，实际 %d (%v)", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 个应为 %s，实际 %s", i, want[i], got[i])
		}
	}
}

func TestSpecSizeSmallPrefixes(t *testing.T) {
	cases := map[string]uint64{
		"10.0.0.0/32": 1,
		"10.0.0.0/31": 2,
		"10.0.0.0/24": 254,
		"10.0.0.0/16": 65534,
	}
	for in, want := range cases {
		specs, err := probe.ParseSpecs(in)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", in, err)
		}
		if got := specs[0].Size(); got != want {
			t.Fatalf("%s 应为 %d，实际 %d", in, want, got)
		}
	}
}

func TestParseSpecsDedupeDomains(t *testing.T) {
	specs, _ := probe.ParseSpecs("a.example.com\nA.example.com\nb.example.com")
	domains := probe.Domains(specs)
	if len(domains) != 2 {
		t.Fatalf("域名应去重，实际 %v", domains)
	}
}

func TestTotalSize(t *testing.T) {
	specs, _ := probe.ParseSpecs("10.0.0.0/24\n1.2.3.4\nexample.com")
	if got := probe.TotalSize(specs); got != 254+1+1 {
		t.Fatalf("总数应为 256，实际 %d", got)
	}
}
