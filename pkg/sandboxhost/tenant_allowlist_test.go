// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package sandboxhost

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func allowlists() []TenantAllowlist {
	return []TenantAllowlist{
		{MAC: "06:6d:73:00:00:02", Destinations: []netip.Prefix{
			netip.MustParsePrefix("140.82.112.0/20"), netip.MustParsePrefix("140.82.113.5/32"), // inside the /20
			netip.MustParsePrefix("151.101.0.223/32"), netip.MustParsePrefix("2001:db8::/32"),
		}},
		{MAC: "06:6d:73:00:00:03"},
	}
}

// The egress chain refuses an allowlist-range source every destination
// not paired with it, before any other accept, and admits its resolvers on
// the DNS port only (a separate set); prefixes are collapsed and non-IPv4
// ones dropped, so the interval set never sees an overlap.
func TestTenantAllowlistScript(t *testing.T) {
	e := testEgress()
	if rules := e.TenantEgressRuleset(); !strings.Contains(rules, "ip saddr != 10.231.0.0/24 counter drop\n    ether saddr 06:6d:73:00:00:00-06:6d:73:ff:ff:ff jump allowlist\n") ||
		!strings.Contains(rules, "  chain allowlist {\n    ether saddr . ip daddr @allow_dsts return\n    meta l4proto { tcp, udp } th dport 53 ether saddr . ip daddr @allow_dns return\n    counter reject with icmpx admin-prohibited\n  }") {
		t.Fatalf("egress chain does not confine allowlist sources first:\n%s", rules)
	}
	script, err := e.TenantAllowlistScript(allowlists())
	if err != nil {
		t.Fatal(err)
	}
	want := "flush set inet mcsbx_sandbox_egress allow_dsts\n" +
		"add element inet mcsbx_sandbox_egress allow_dsts { 06:6d:73:00:00:02 . 140.82.112.0/20, 06:6d:73:00:00:02 . 151.101.0.223/32 }\n" +
		"flush set inet mcsbx_sandbox_egress allow_dns\n" +
		"add element inet mcsbx_sandbox_egress allow_dns { 06:6d:73:00:00:02 . 1.1.1.1/32, 06:6d:73:00:00:03 . 1.1.1.1/32 }\n"
	if script != want {
		t.Fatalf("script:\n%s\nwant:\n%s", script, want)
	}
	if empty, _ := e.TenantAllowlistScript(nil); strings.Contains(empty, "add element") {
		t.Fatalf("empty script adds elements:\n%s", empty)
	}
	for name, lists := range map[string][]TenantAllowlist{
		"address off the range": {{MAC: "02:42:0a:e7:00:02"}},
		"upper-case address":    {{MAC: "06:6D:73:00:00:02"}},
		"duplicate address":     {{MAC: "06:6d:73:00:00:02"}, {MAC: "06:6d:73:00:00:02"}},
	} {
		if _, err := e.TenantAllowlistScript(lists); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Overlapping destinations collapse to one element.
	wide := []TenantAllowlist{{MAC: "06:6d:73:00:00:04", Destinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("1.1.1.0/24")}}}
	if script, _ := e.TenantAllowlistScript(wide); !strings.Contains(script, "allow_dsts { 06:6d:73:00:00:04 . 0.0.0.0/0 }") {
		t.Fatalf("overlap not collapsed:\n%s", script)
	}
}

// Loaded into a real table and fed real packets (in a throwaway network
// namespace: a bridge, a sandbox namespace behind it and an upstream
// dummy), the static rule fails closed: an allowlist-range source reaches
// nothing until its pairs are loaded, then only its destination and the
// resolver on udp/tcp 53 (not the resolver's other ports, not ICMP to it),
// while an ordinary (public) source is unaffected. Each refusal counts on
// the allowlist chain's reject rule. Skipped without root, nft or ip.
func TestTenantAllowlistFiltersPackets(t *testing.T) {
	nft := "/usr/sbin/nft"
	if path, err := exec.LookPath("nft"); err == nil {
		nft = path
	} else if _, err := os.Stat(nft); err != nil {
		t.Skip("nft not installed")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	if os.Geteuid() != 0 || exec.Command("unshare", "-n", "-m", "true").Run() != nil {
		t.Skip("needs root network namespaces")
	}
	e := testEgress()
	e.Bridge = "mcsbxeg0"
	script, _ := e.TenantAllowlistScript([]TenantAllowlist{{MAC: "06:6d:73:00:00:05", Destinations: []netip.Prefix{netip.MustParsePrefix("198.19.0.0/24")}}})
	shell := fmt.Sprintf(`set -e
export PATH=/usr/sbin:/sbin:$PATH
mount -t tmpfs t /run; mkdir -p /run/netns
ip link add mcsbxeg0 type bridge; ip addr add 10.231.0.1/24 dev mcsbxeg0; ip link set mcsbxeg0 up
ip link add up0 type dummy; ip addr add 198.19.0.1/16 dev up0; ip link set up0 up
ip route add 1.1.1.1/32 dev up0
for a in 198.19.0.9 198.19.1.9 1.1.1.1; do ip neigh add $a lladdr 02:00:00:00:00:09 dev up0; done
for n in 5 6; do
  ip netns add s$n; ip link add v$n type veth peer name p$n; ip link set p$n netns s$n; ip link set v$n master mcsbxeg0 up
  ip -n s$n addr add 10.231.0.$n/24 dev p$n; ip -n s$n link set p$n up; ip -n s$n route add default via 10.231.0.1
done
ip -n s5 link set p5 address 06:6d:73:00:00:05
sysctl -qw net.ipv4.ip_forward=1
"$0" -f - <<'RULES'
%s
RULES
"$0" delete table bridge %s
rej() { "$0" list chain inet %s allowlist | sed -n 's/.*counter packets \([0-9]*\) .*reject.*/\1/p'; }
# admitted: the step adds no refusal; refused: it adds at least one (a
# refused TCP SYN may be retransmitted).
admitted() { before=$(rej); "$@"; [ "$(rej)" = "$before" ] || { echo "refused: $*"; exit 1; }; }
refused() { before=$(rej); "$@"; [ "$(rej)" -gt "$before" ] || { echo "admitted: $*"; exit 1; }; }
send() { ip netns exec $1 ping -c1 -W1 $2 >/dev/null 2>&1 || true; }
udp() { ip netns exec $1 bash -c "echo x >/dev/udp/$2/$3" >/dev/null 2>&1 || true; }
tcp() { ip netns exec $1 timeout 2 bash -c "echo x >/dev/tcp/$2/$3" >/dev/null 2>&1 || true; }
# Before the pairs are loaded the allowlist source reaches nothing.
refused send s5 198.19.0.9
refused udp s5 1.1.1.1 53
admitted send s6 198.19.0.9
"$0" -f - <<'RULES'
%sRULES
admitted send s5 198.19.0.9
refused send s5 198.19.1.9
admitted udp s5 1.1.1.1 53
admitted tcp s5 1.1.1.1 53
refused udp s5 1.1.1.1 443
refused tcp s5 1.1.1.1 443
refused send s5 1.1.1.1
admitted tcp s6 1.1.1.1 443
admitted udp s6 1.1.1.1 443
`, e.TenantEgressRuleset(), TenantIsolationTable, TenantEgressTable, script)
	if out, err := exec.Command("unshare", "-n", "-m", "sh", "-c", shell, nft).CombinedOutput(); err != nil {
		t.Fatalf("allowlist packets: %v\n%s", err, out)
	}
}

// A list that withholds the resolvers (network none at runtime) pairs its
// address with nothing; another list still gets them.
func TestTenantAllowlistScriptNoResolvers(t *testing.T) {
	e := testEgress()
	lists := []TenantAllowlist{{MAC: "06:6d:73:00:00:07", NoResolvers: true}, {MAC: "06:6d:73:00:00:08"}}
	script, err := e.TenantAllowlistScript(lists)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "06:6d:73:00:00:07") || !strings.Contains(script, "06:6d:73:00:00:08 . ") {
		t.Fatalf("script %s", script)
	}
}
