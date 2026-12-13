package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amindarwishorg/vaslid-panel/internal/auth"
	"github.com/amindarwishorg/vaslid-panel/internal/contract"
	"github.com/amindarwishorg/vaslid-panel/internal/jobs"
	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Automatic Core & Host creation for one IP (v1.1.0, docs/ip-pool.md §7).
//
// The admin picks an IP of a node, who may use it (dedicated / selected
// users / public), the protocols and Xray variants, and a group. The panel
// then, as a background job with real progress:
//   1. checks the IP (node online, agent features, address on the node,
//      DNS of the IP's domain, TLS prerequisites);
//   2. applies the access (assign / selected / public) — never weaker than
//      asked, and refused when the IP belongs to someone else;
//   3. creates one core per selected variant (Xray: one core per
//      protocol+transport+security, Shadowsocks: one per method, Hysteria2,
//      WireGuard), activated on the node and bound to the IP (the main IP:
//      shared cores), with free ports on that address; IKEv2/XAuth/L2TP
//      (v1.2.0) also get one core per IP: own strongSwan connection on the
//      IP's address, own identity (the IP's domain), certificate and PSK;
//   4. creates the hosts (Ungrouped) and adds them to the chosen group
//      (none: they stay Ungrouped = usable by nobody);
//   5. pushes the node state, waits for the agent to apply it, reads each
//      core's apply status and checks every TLS host like a client.
//
// Idempotent: every core it creates carries an auto_key (IP + variant); a
// second run reuses the core and its inbound, and the unique host keys stop
// duplicate hosts. One variant failing never stops the others; each item
// reports its own result.

// wizardVariant is one Xray protocol/transport/security combination the
// code supports (protocols.TransportMatrix, minus VMess+REALITY).
type wizardVariant struct {
	ID          string `json:"id"`
	Protocol    string `json:"protocol"`
	Transport   string `json:"transport"`
	Security    string `json:"security"`
	NeedsDomain bool   `json:"needs_domain"`
	Insecure    bool   `json:"insecure"` // no TLS: traffic not encrypted by the transport
}

func xrayVariants() []wizardVariant {
	var out []wizardVariant
	for _, p := range []string{"vless", "vmess", "trojan"} {
		for _, t := range []string{"tcp", "ws", "grpc"} {
			for _, sec := range protocols.TransportMatrix[t] {
				if sec == "reality" && p == "vmess" {
					continue
				}
				if sec == "none" && p == "trojan" {
					continue // Trojan's password travels in clear without TLS
				}
				out = append(out, wizardVariant{ID: p + "-" + t + "-" + sec, Protocol: p, Transport: t, Security: sec, NeedsDomain: sec == "tls", Insecure: sec == "none"})
			}
		}
	}
	return out
}

func (s *Server) wizardOptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"xray":                xrayVariants(),
		"shadowsocks":         protocols.SSMethods,
		"protocols":           []string{"hysteria2", "wireguard", "ikev2", "ipsec", "l2tp"},
		"default_reality_sni": protocols.DefaultRealitySNI,
	})
}

type provisionIn struct {
	Access     string   `json:"access"` // keep | dedicated | selected | public
	UserIDs    []int64  `json:"user_ids"`
	Xray       []string `json:"xray"`
	SS         []string `json:"shadowsocks"`
	Hysteria2  bool     `json:"hysteria2"`
	WireGuard  bool     `json:"wireguard"`
	IKEv2      bool     `json:"ikev2"`
	XAuth      bool     `json:"ipsec"`
	L2TP       bool     `json:"l2tp"`
	GroupID    int64    `json:"group_id"` // 0 = Ungrouped
	RealitySNI string   `json:"reality_sni"`
}

// ProvisionItem is the result of one core/host of a run.
type ProvisionItem struct {
	Key     string   `json:"key"`
	Core    string   `json:"core,omitempty"`
	CoreID  int64    `json:"core_id,omitempty"`
	Created bool     `json:"created"`
	Hosts   []int64  `json:"hosts"`
	Status  string   `json:"status"` // ok | warn (runs, not reachable yet) | error | skipped | pending
	Error   string   `json:"error,omitempty"`
	Checks  []string `json:"checks,omitempty"`
}

var provisionMu sync.Mutex // one run at a time (port choice, names)

func (s *Server) provisionIP(w http.ResponseWriter, r *http.Request) {
	n, ip, ok := s.nodeAndIP(w, r)
	if !ok {
		return
	}
	var in provisionIn
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if in.Access == "" {
		in.Access = "keep"
	}
	switch in.Access {
	case "keep", store.IPAccessDedicated, store.IPAccessSelected, store.IPAccessPublic:
	default:
		badRequest(w, "حالت دسترسی نامعتبر است")
		return
	}
	if in.Access == store.IPAccessDedicated && len(in.UserIDs) != 1 {
		badRequest(w, "برای IP اختصاصی دقیقاً یک کاربر انتخاب کنید")
		return
	}
	if in.Access == store.IPAccessSelected && len(in.UserIDs) == 0 {
		badRequest(w, "حداقل یک کاربر انتخاب کنید")
		return
	}
	if len(in.Xray)+len(in.SS) == 0 && !in.Hysteria2 && !in.WireGuard && !in.IKEv2 && !in.XAuth && !in.L2TP {
		badRequest(w, "حداقل یک پروتکل انتخاب کنید")
		return
	}
	if in.GroupID != 0 {
		if _, err := s.S.GetGroup(r.Context(), in.GroupID); err != nil {
			badRequest(w, "گروه انتخاب‌شده وجود ندارد")
			return
		}
	}
	p := principal(r)
	job := s.Jobs.Start("provision", n.Name+" "+ip.PublicIP, p.AdminID, func(ctx context.Context, j *jobs.Job) error {
		return s.runProvision(ctx, j, n.ID, ip.ID, in, p)
	})
	s.audit(r, "ip_provision_started", n.Name, ip.PublicIP)
	writeJSON(w, 202, map[string]string{"job": job.ID})
}

func (s *Server) runProvision(ctx context.Context, j *jobs.Job, nodeID, ipID int64, in provisionIn, p *auth.Principal) error {
	provisionMu.Lock()
	defer provisionMu.Unlock()
	say := func(format string, a ...any) { fmt.Fprintf(j, format+"\n", a...) }
	var items []*ProvisionItem
	result := func() {
		b, _ := json.Marshal(items)
		say("RESULT %s", b)
	}
	defer result()
	actor := p.Username
	n, err := s.S.GetNode(ctx, nodeID)
	if err != nil {
		say("✗ نود یافت نشد")
		return err
	}
	ip, err := s.S.GetNodeIP(ctx, ipID)
	if err != nil {
		say("✗ IP یافت نشد")
		return err
	}
	main := ip.IsMain()
	// 1. the IP
	say("[1] بررسی IP %s (%s) روی نود %s", ip.PublicIP, ip.LocalIP, n.Name)
	switch {
	case n.Status != "online":
		say("✗ نود آنلاین نیست (%s)", n.Status)
		return fmt.Errorf("node offline")
	case !main && !protocols.NodeHasFeature(n, protocols.FeatureIPPool):
		say("✗ ایجنت نود از IP Pool پشتیبانی نمی‌کند؛ ابتدا نود را آپدیت کنید")
		return fmt.Errorf("agent without ippool")
	case ip.Status == store.IPReleasing:
		say("✗ IP در حال آزادسازی است؛ پس از تأیید نود دوباره تلاش کنید")
		return fmt.Errorf("releasing")
	case ip.OSState == "missing" || ip.MissingSince != nil:
		say("✗ آدرس %s روی نود وجود ندارد؛ ابتدا آن را روی سرور تنظیم و «همگام‌سازی IP» کنید", ip.LocalIP)
		return fmt.Errorf("address missing")
	case ip.Status == store.IPError || ip.Status == store.IPDisabled:
		say("✗ وضعیت IP «%s» است؛ ابتدا مشکل را رفع یا IP را فعال کنید", ip.Status)
		return fmt.Errorf("ip %s", ip.Status)
	}
	say("✓ نود آنلاین، آدرس روی نود موجود، ایجنت %s", n.AgentVersion)
	domain := ip.Domain
	if main && domain == "" && isHostname(n.Address) {
		domain = n.Address
	}
	// DNS of the IP's domain
	if domain != "" {
		addrs, err := net.DefaultResolver.LookupHost(ctx, domain)
		match := false
		for _, a := range addrs {
			if a == ip.PublicIP {
				match = true
			}
		}
		switch {
		case err != nil:
			say("⚠ DNS: دامنه %s resolve نمی‌شود (%v)؛ کانفیگ‌های TLS این IP ساخته نمی‌شوند", domain, err)
			domain = ""
		case !match:
			say("⚠ DNS: %s به %s اشاره می‌کند، نه %s (اگر Cloudflare Proxy روشن است، برای VPN آن را DNS-only کنید)؛ کانفیگ‌های TLS ساخته نمی‌شوند", domain, strings.Join(addrs, ","), ip.PublicIP)
			domain = ""
		default:
			say("✓ DNS: %s → %s", domain, ip.PublicIP)
		}
	} else {
		say("⚠ این IP دامنه ندارد: فقط کانفیگ‌های بدون گواهی دامنه (REALITY، Shadowsocks، WireGuard، ...) ساخته می‌شوند")
	}
	// 2. access
	say("[2] دسترسی: %s", in.Access)
	if err := s.provisionAccess(ctx, n, ip, in, actor, say); err != nil {
		say("✗ %s", errText(err))
		return err
	}
	ip, _ = s.S.GetNodeIP(ctx, ipID)
	// 3. cores
	say("[3] ساخت هسته‌ها")
	label := s.ownerLabel(ctx, ip)
	var touched []int64
	add := func(it *ProvisionItem) {
		items = append(items, it)
		if it.CoreID != 0 && it.Status != "error" {
			touched = append(touched, it.CoreID)
		}
	}
	vars := map[string]wizardVariant{}
	for _, v := range xrayVariants() {
		vars[v.ID] = v
	}
	for _, id := range uniqSorted(in.Xray) {
		v, ok := vars[id]
		if !ok {
			add(&ProvisionItem{Key: "xray:" + id, Status: "error", Error: "ترکیب پشتیبانی نمی‌شود"})
			continue
		}
		if v.NeedsDomain && domain == "" {
			add(&ProvisionItem{Key: "xray:" + id, Status: "skipped", Error: "TLS به دامنه معتبر با DNS درست نیاز دارد"})
			say("- %s: رد شد (دامنه معتبر ندارد)", id)
			continue
		}
		add(s.provisionXray(ctx, n, ip, v, "", domain, label, in, say))
	}
	for _, m := range uniqSorted(in.SS) {
		ok := false
		for _, x := range protocols.SSMethods {
			ok = ok || x == m
		}
		if !ok {
			add(&ProvisionItem{Key: "ss:" + m, Status: "error", Error: "الگوریتم پشتیبانی نمی‌شود"})
			continue
		}
		add(s.provisionXray(ctx, n, ip, wizardVariant{ID: "ss-" + m, Protocol: "shadowsocks", Transport: "tcp", Security: "none"}, m, domain, label, in, say))
	}
	if in.Hysteria2 {
		add(s.provisionSimple(ctx, n, ip, contract.ProtoHysteria2, domain, label, say))
	}
	if in.WireGuard {
		add(s.provisionSimple(ctx, n, ip, contract.ProtoWireGuard, domain, label, say))
	}
	for _, x := range []struct {
		on    bool
		proto string
	}{{in.IKEv2, contract.ProtoIKEv2}, {in.XAuth, contract.ProtoIPsec}, {in.L2TP, contract.ProtoL2TP}} {
		if x.on {
			add(s.provisionIPsec(ctx, n, ip, x.proto, domain, label, say))
		}
	}
	if len(touched) == 0 {
		say("✗ هیچ هسته‌ای ساخته نشد")
		return fmt.Errorf("nothing created")
	}
	// 4. hosts and group
	say("[4] ساخت هاست‌ها")
	s.autoHosts(ctx, touched, true)
	hosts, _ := s.S.ListHosts(ctx, "")
	var groupIDs []int64
	for _, it := range items {
		if it.CoreID == 0 || it.Status == "error" {
			continue
		}
		for _, h := range hosts {
			if h.CoreID != it.CoreID || h.NodeID == nil || *h.NodeID != n.ID {
				continue
			}
			mine := h.IPID != nil && *h.IPID == ip.ID
			if main {
				mine = h.IPID == nil || *h.IPID == ip.ID
			}
			if mine {
				it.Hosts = append(it.Hosts, h.ID)
				groupIDs = append(groupIDs, h.ID)
			}
		}
		say("- %s: %d هاست", it.Core, len(it.Hosts))
	}
	if in.GroupID != 0 && len(groupIDs) > 0 {
		errs := s.S.BulkHostAccess(ctx, groupIDs, store.HostAccessChange{Mode: "add_group", GroupID: in.GroupID})
		bad := 0
		for _, e := range errs {
			if e != nil {
				bad++
			}
		}
		g, _ := s.S.GetGroup(ctx, in.GroupID)
		gname := ""
		if g != nil {
			gname = g.Name
		}
		say("✓ %d هاست به گروه «%s» اضافه شد (%d خطا)", len(groupIDs)-bad, gname, bad)
	} else {
		say("⚠ گروهی انتخاب نشد: هاست‌ها «بدون گروه» هستند و تا تعیین دسترسی برای هیچ کاربری قابل استفاده نیستند")
	}
	// 5. apply and verify
	say("[5] اعمال روی نود و بررسی")
	s.Nodes.Changed(ctx)
	s.Nodes.SyncNow(ctx, n.ID)
	deadline := time.Now().Add(90 * time.Second)
	for {
		nn, err := s.S.GetNode(ctx, n.ID)
		if err == nil && nn.AppliedRevision >= nn.DesiredRevision {
			say("✓ نود revision %d را اعمال کرد", nn.AppliedRevision)
			break
		}
		if time.Now().After(deadline) {
			say("⚠ نود در ۹۰ ثانیه وضعیت جدید را اعمال نکرد؛ وضعیت هسته‌ها را بعداً در صفحه هسته‌ها ببینید")
			break
		}
		time.Sleep(3 * time.Second)
		s.Nodes.SyncNow(ctx, n.ID)
	}
	// v1.6.0 (V-12): wait for the Let's Encrypt certificate of the IP's
	// domain (the agent reports its orders) instead of reporting the TLS
	// cores as failing while it is being issued
	if ip.Domain != "" {
		s.waitCert(ctx, n.ID, ip.Domain, say)
	}
	for _, it := range items {
		if it.CoreID == 0 || it.Status == "error" || it.Status == "skipped" {
			continue
		}
		c, err := s.S.GetCore(ctx, it.CoreID)
		if err != nil {
			continue
		}
		for _, cn := range c.Nodes {
			if cn.NodeID != n.ID {
				continue
			}
			switch cn.Status {
			case "running":
				it.Status = "ok"
			case "pending":
				it.Status = "pending"
			default:
				it.Status = "error"
				it.Error = cn.Status + ": " + cn.Error
			}
		}
		for _, hid := range it.Hosts {
			h, err := s.S.GetHost(ctx, hid)
			if err != nil {
				continue
			}
			switch h.Protocol {
			case contract.ProtoWireGuard, contract.ProtoHysteria2, contract.ProtoIKEv2, contract.ProtoIPsec, contract.ProtoL2TP:
				// UDP: an unanswered probe proves nothing; only DNS is checked
				line := h.Address + ": UDP (reachability is tested by a real client, not from the panel)"
				if isHostname(h.Address) {
					addrs, _ := net.DefaultResolver.LookupHost(ctx, h.Address)
					line += " dns=" + strings.Join(addrs, ",")
				}
				it.Checks = append(it.Checks, line)
				continue
			}
			chk := s.runHostCheck(ctx, h)
			line := fmt.Sprintf("%s:%d dns=%v reachable=%v", h.Address, chk.Port, chk.DNSMatch, chk.Reachable)
			if chk.Security == "tls" {
				line += fmt.Sprintf(" cert_verified=%v", chk.Verified)
			}
			if len(chk.Issues) > 0 {
				line += " — " + strings.Join(chk.Issues, "؛ ")
			}
			it.Checks = append(it.Checks, line)
			if it.Status == "ok" && (!chk.Reachable || chk.Security == "tls" && !chk.Verified) {
				// the core runs on the node but clients cannot use it yet
				it.Status = "warn"
				if !chk.Reachable {
					it.Error = fmt.Sprintf("هسته روی نود اجرا می‌شود اما پورت %d از اینترنت در دسترس نیست: فایروال ارائه‌دهنده (مثلاً Security Group در AWS) را برای این پورت باز کنید", chk.Port)
				} else {
					it.Error = "گواهی TLS هنوز معتبر نیست (صدور گواهی Let's Encrypt چند دقیقه طول می‌کشد؛ پورت 80 باید باز باشد)"
				}
			}
		}
		mark := "✓"
		switch it.Status {
		case "warn":
			mark = "⚠"
		case "ok":
		default:
			mark = "✗"
		}
		say("%s %s: %s %s", mark, it.Core, it.Status, it.Error)
		for _, c := range it.Checks {
			say("    %s", c)
		}
	}
	s.firewallHints(ctx, n, ip, items, say)
	s.S.Audit(ctx, actor, "ip_provision", ip.PublicIP, fmt.Sprintf("node %s, access %s, %d items", n.Name, in.Access, len(items)), "")
	return nil
}

func isHostname(a string) bool { return net.ParseIP(a) == nil && strings.Contains(a, ".") }

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// provisionAccess applies the requested access to the IP.
func (s *Server) provisionAccess(ctx context.Context, n *store.Node, ip *store.NodeIP, in provisionIn, actor string, say func(string, ...any)) error {
	if err := s.checkIPModeAllowed(ctx, n, ip, in.Access, in.UserIDs); err != nil {
		return err
	}
	if ip.IsMain() && (in.Access == "keep" || in.Access == store.IPAccessPublic && ip.Access == store.IPAccessPublic && ip.InService()) {
		say("✓ IP اصلی: %s", ip.Access)
		return nil
	}
	switch in.Access {
	case "keep":
		if !ip.InService() {
			return &store.ValidationError{Msg: "IP هنوز به کسی واگذار نشده است؛ حالت دسترسی را انتخاب کنید"}
		}
		say("✓ دسترسی فعلی حفظ شد (%s)", ip.Access)
	case store.IPAccessDedicated:
		uid := in.UserIDs[0]
		if ip.OwnerUserID != nil && *ip.OwnerUserID == uid && ip.Access == store.IPAccessDedicated {
			say("✓ IP قبلاً به همین کاربر اختصاص دارد")
			return nil
		}
		if ip.Status != store.IPAvailable && ip.Status != store.IPReserved {
			return &store.ValidationError{Msg: "IP در اختیار کاربر یا کاربران دیگری است (یا عمومی است)؛ ابتدا آن را آزاد کنید"}
		}
		if _, err := s.S.AssignNodeIP(ctx, ip.ID, uid, actor); err != nil {
			return err
		}
		say("✓ IP به کاربر اختصاص یافت")
	default:
		if !protocols.NodeHasFeature(n, protocols.FeatureIPAccess) {
			return &store.ValidationError{Msg: "ایجنت این نود از IP اشتراکی/عمومی پشتیبانی نمی‌کند؛ ابتدا نود را به v1.1.0 آپدیت کنید"}
		}
		_, removed, err := s.S.SetNodeIPAccess(ctx, ip.ID, in.Access, in.UserIDs, actor)
		if err != nil {
			return err
		}
		for _, u := range removed {
			s.Nodes.Revoke(u)
		}
		say("✓ دسترسی %s با %d کاربر ثبت شد", in.Access, len(in.UserIDs))
	}
	return nil
}

// ownerLabel names cores of an IP: the owner's username for a dedicated
// IP, else the address.
func (s *Server) ownerLabel(ctx context.Context, ip *store.NodeIP) string {
	if ip.Access == store.IPAccessDedicated && ip.OwnerUserID != nil && ip.OwnerName != "" {
		return ip.OwnerName
	}
	return "ip-" + strings.ReplaceAll(ip.PublicIP, ".", "-")
}

// usedPorts: "port/proto" -> bind addresses ("" = every address) of the
// cores active on the node.
func (s *Server) usedPorts(ctx context.Context, nodeID int64) (map[string][]string, map[string]bool) {
	cores, _ := s.S.ListCores(ctx, "")
	ips, _ := s.S.ListNodeIPs(ctx, nodeID)
	local := map[int64]string{}
	for _, ip := range ips {
		if !ip.IsMain() {
			local[ip.ID] = ip.LocalIP
		}
	}
	used := map[string][]string{}
	subnets := map[string]bool{}
	for _, c := range cores {
		if c.Protocol == contract.ProtoWireGuard {
			var wc protocols.WireGuardConfig
			json.Unmarshal(c.Config, &wc)
			subnets[wc.Subnet] = true
		}
		for _, cn := range c.Nodes {
			if cn.NodeID != nodeID {
				continue
			}
			bind := ""
			if cn.IPID != nil && c.Protocol != contract.ProtoWireGuard {
				bind = local[*cn.IPID]
			}
			if a, ok := protocols.Adapter(c.Protocol); ok {
				for _, p := range a.Ports(c) {
					used[p] = append(used[p], bind)
				}
			}
		}
	}
	return used, subnets
}

// pickFreePort picks a port for proto on bind ("" = every address): free on
// that address and on every address (a wildcard listener takes it all).
func pickFreePort(used map[string][]string, proto, bind string, prefer []int) int {
	free := func(p int) bool {
		if p == 80 || p == 62050 || p == 22 {
			return false
		}
		for _, b := range used[strconv.Itoa(p)+"/"+proto] {
			if b == "" || bind == "" || b == bind {
				return false
			}
		}
		return true
	}
	for _, p := range prefer {
		if free(p) {
			return p
		}
	}
	for p := 20000; p < 60000; p++ {
		if free(p) {
			return p
		}
	}
	return 0
}

var (
	tlsPorts   = []int{443, 8443, 2053, 2083, 2087, 2096, 9443, 10443, 11443, 12443}
	plainPorts = []int{8080, 8880, 2052, 2082, 2086, 2095, 10080, 11080}
)

// ensureCore finds the core of an auto key, or creates it with mk; then
// activates it on the node (bound to the IP unless main) and validates
// the node's ports. A core it created is removed again on failure.
func (s *Server) ensureCore(ctx context.Context, n *store.Node, ip *store.NodeIP, key string, mk func() (*store.Core, error)) (*store.Core, bool, error) {
	created := false
	var c *store.Core
	if id := s.S.CoreIDByAutoKey(ctx, key); id != 0 {
		c, _ = s.S.GetCore(ctx, id)
	}
	if c == nil {
		var err error
		if c, err = mk(); err != nil {
			return nil, false, err
		}
		created = true
		if err := s.S.SetCoreAutoKey(ctx, c.ID, key); err != nil {
			s.S.DeleteCore(ctx, c.ID)
			return nil, false, err
		}
	}
	fail := func(err error) (*store.Core, bool, error) {
		if created {
			s.S.DeleteCore(ctx, c.ID)
		}
		return nil, false, err
	}
	nodes := []int64{n.ID}
	for _, cn := range c.Nodes {
		if cn.NodeID != n.ID {
			nodes = append(nodes, cn.NodeID)
		}
	}
	var bindings map[string]int64
	if !ip.IsMain() && bindable(c.Protocol) {
		bindings = map[string]int64{strconvI(n.ID): ip.ID}
	}
	if err := s.checkCoreNodes(ctx, c, nodes, bindings); err != nil {
		return fail(err)
	}
	if err := s.S.SetCoreNodes(ctx, c.ID, nodes); err != nil {
		return fail(err)
	}
	if err := s.applyCoreBindings(ctx, c, bindings); err != nil {
		return fail(err)
	}
	c, _ = s.S.GetCore(ctx, c.ID)
	return c, created, nil
}

func coreName(label, variant string) string {
	n := label + "-" + variant
	if len(n) > 64 {
		n = n[:64]
	}
	return n
}

// upgradeToDomain: the IKEv2 and Hysteria2 cores the wizard created for an
// IP without a domain are self-signed for the bare address (IKEv2) or for
// www.bing.com (Hysteria2, links with insecure=1 and a pin). Phones refuse
// the IKEv2 one (their built-in client trusts public CAs only; real test
// node: IKEv2 through a tunnel exit failed with AUTH_FAILED, the owner's
// "IKEv2 Tunnel fails") and clients without pin support refuse the
// Hysteria2 one. Adding a domain to the IP later and provisioning again
// kept them, because the wizard reuses its cores. Once the IP has a domain
// both switch to Let's Encrypt for that domain. Cores an admin changed
// (another source, server address or SNI) are left alone. It reports the
// protocols switched.
func (s *Server) upgradeToDomain(ctx context.Context, ip *store.NodeIP, domain string) ([]string, error) {
	if domain == "" {
		return nil, nil
	}
	var done []string
	for _, proto := range []string{contract.ProtoIKEv2, contract.ProtoHysteria2} {
		id := s.S.CoreIDByAutoKey(ctx, fmt.Sprintf("ip%d:%s", ip.ID, proto))
		if id == 0 {
			continue
		}
		c, err := s.S.GetCore(ctx, id)
		if err != nil {
			return done, err
		}
		var raw []byte
		switch proto {
		case contract.ProtoIKEv2:
			var cfg protocols.IKEv2Config
			if json.Unmarshal(c.Config, &cfg) != nil || cfg.AuthMode != "cert" || cfg.CertSource != "self" || cfg.ServerAddress != ip.PublicIP {
				continue
			}
			cfg.CertSource, cfg.ServerAddress = "acme", domain
			raw, _ = json.Marshal(cfg)
		case contract.ProtoHysteria2:
			var cfg protocols.HysteriaConfig
			if json.Unmarshal(c.Config, &cfg) != nil || cfg.TLSMode != "self" || cfg.SNI != "www.bing.com" {
				continue
			}
			cfg.TLSMode, cfg.SNI = "acme", domain
			raw, _ = json.Marshal(cfg)
		}
		a, _ := protocols.Adapter(proto)
		conf, sec, err := a.Normalize(protocols.CoreInput{Protocol: c.Protocol, Config: raw, Secrets: map[string]string{}}, c, s.Env())
		if err != nil {
			return done, err
		}
		c.Config, c.Secrets = conf, sec
		if _, err := s.S.SaveCore(ctx, c); err != nil {
			return done, err
		}
		done = append(done, proto)
	}
	return done, nil
}

// UpgradeDomainCerts runs upgradeToDomain for every pool IP with a domain
// at panel start: installations updated to v1.6.0 get Let's Encrypt for the
// self-signed IKEv2 and Hysteria2 cores the wizard made before the IP had a
// domain, without the admin saving each IP. Audited; nodes get the change
// at their next sync.
func (s *Server) UpgradeDomainCerts(ctx context.Context) {
	ns, err := s.S.ListNodes(ctx)
	if err != nil {
		return
	}
	changed := false
	for _, n := range ns {
		ips, err := s.S.ListNodeIPs(ctx, n.ID)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			up, err := s.upgradeToDomain(ctx, ip, ip.Domain)
			if err != nil {
				s.Log.Warn("core of the IP not switched to Let's Encrypt", "ip", ip.PublicIP, "err", err)
			}
			for _, proto := range up {
				changed = true
				s.Log.Info("core switched from self-signed to Let's Encrypt", "ip", ip.PublicIP, "domain", ip.Domain, "protocol", proto)
				s.S.Audit(ctx, "system", proto+"_acme", n.Name, ip.Domain, "")
			}
		}
	}
	if changed {
		s.S.BumpRevisions(ctx, nil)
	}
}

// saveNamedCore saves a new core, adding a suffix when the name is taken.
func (s *Server) saveNamedCore(ctx context.Context, c *store.Core, suffix string) (*store.Core, error) {
	out, err := s.S.SaveCore(ctx, c)
	if err != nil && strings.Contains(errText(err), "نام") && suffix != "" {
		c.Name = coreName(c.Name, suffix)
		out, err = s.S.SaveCore(ctx, c)
	}
	return out, err
}

func (s *Server) provisionXray(ctx context.Context, n *store.Node, ip *store.NodeIP, v wizardVariant, ssMethod, domain, label string, in provisionIn, say func(string, ...any)) *ProvisionItem {
	key := fmt.Sprintf("ip%d:xray:%s", ip.ID, v.ID)
	it := &ProvisionItem{Key: key, Hosts: []int64{}}
	bind := ""
	if !ip.IsMain() {
		bind = ip.LocalIP
	}
	c, created, err := s.ensureCore(ctx, n, ip, key, func() (*store.Core, error) {
		a, _ := protocols.Adapter(contract.ProtoXray)
		cfg, sec, err := a.Normalize(protocols.CoreInput{Protocol: contract.ProtoXray}, nil, s.Env())
		if err != nil {
			return nil, err
		}
		c, err := s.saveNamedCore(ctx, &store.Core{Name: coreName(label, v.ID), Protocol: contract.ProtoXray, Config: cfg, Secrets: sec,
			Note: "automatic: " + ip.PublicIP + " " + v.ID}, n.Name)
		if err != nil {
			return nil, err
		}
		used, _ := s.usedPorts(ctx, n.ID)
		prefer := tlsPorts
		if v.Security == "none" {
			prefer = plainPorts
		}
		port := pickFreePort(used, "tcp", bind, prefer)
		if port == 0 {
			s.S.DeleteCore(ctx, c.ID)
			return nil, &store.ValidationError{Msg: "پورت آزاد پیدا نشد"}
		}
		ib := protocols.InboundInput{Tag: fmt.Sprintf("a%d-%s", ip.ID, v.ID), Protocol: v.Protocol, Transport: v.Transport, Security: v.Security, Port: port, SSMethod: ssMethod}
		if len(ib.Tag) > 48 {
			ib.Tag = ib.Tag[:48]
		}
		switch v.Transport {
		case "ws":
			ib.Path = fmt.Sprintf("/v%d", ip.ID)
		case "grpc":
			ib.ServiceName = fmt.Sprintf("g%d", ip.ID)
		}
		switch v.Security {
		case "tls":
			ib.SNI, ib.TLSMode = domain, "acme"
			if v.Transport == "tcp" || v.Transport == "ws" {
				ib.ALPN = []string{"http/1.1"}
			}
		case "reality":
			sni := strings.TrimSpace(in.RealitySNI)
			if sni == "" {
				sni = protocols.DefaultRealitySNI
			}
			m := protocols.GenerateReality(sni)
			ib.SNI, ib.RealityDest, ib.RealityPriv, ib.ShortIDs = sni, m.Dest, m.PrivateKey, m.ShortIDs
			ib.Fingerprint = "chrome"
		}
		sib, err := protocols.NormalizeInbound(c.ID, ib, nil)
		if err == nil {
			_, err = s.S.SaveInbound(ctx, sib)
		}
		if err != nil {
			s.S.DeleteCore(ctx, c.ID)
			return nil, err
		}
		return s.S.GetCore(ctx, c.ID)
	})
	if err != nil {
		it.Status, it.Error = "error", errText(err)
		say("✗ %s: %s", v.ID, it.Error)
		return it
	}
	it.Core, it.CoreID, it.Created, it.Status = c.Name, c.ID, created, "pending"
	port := 0
	if len(c.Inbounds) > 0 {
		port = c.Inbounds[0].Port
	}
	say("✓ %s: هسته «%s» (%s، پورت %d)", v.ID, c.Name, map[bool]string{true: "جدید", false: "موجود"}[created], port)
	return it
}

func (s *Server) provisionSimple(ctx context.Context, n *store.Node, ip *store.NodeIP, proto, domain, label string, say func(string, ...any)) *ProvisionItem {
	key := fmt.Sprintf("ip%d:%s", ip.ID, proto)
	it := &ProvisionItem{Key: key, Hosts: []int64{}}
	bind := ""
	if !ip.IsMain() {
		bind = ip.LocalIP
	}
	c, created, err := s.ensureCore(ctx, n, ip, key, func() (*store.Core, error) {
		used, subnets := s.usedPorts(ctx, n.ID)
		var cfg any
		switch proto {
		case contract.ProtoHysteria2:
			port := pickFreePort(used, "udp", bind, []int{443, 8443, 2053, 9443, 10443})
			hc := protocols.HysteriaConfig{Port: port, TLSMode: "self", SNI: "www.bing.com"}
			if domain != "" {
				hc.TLSMode, hc.SNI = "acme", domain
			}
			cfg = hc
		case contract.ProtoWireGuard:
			// a WireGuard socket takes every address: its port is unique per node
			port := pickFreePort(used, "udp", "", []int{51820, 51821, 51822, 51823, 51824, 51825, 51826, 51827, 51828, 51829})
			subnet := ""
			for _, o := range wgSubnets() {
				if !subnets[o] {
					subnet = o
					break
				}
			}
			if subnet == "" {
				return nil, &store.ValidationError{Msg: "زیرشبکه آزاد WireGuard پیدا نشد"}
			}
			cfg = protocols.WireGuardConfig{Port: port, MTU: 1420, Subnet: subnet}
		}
		raw, _ := json.Marshal(cfg)
		a, _ := protocols.Adapter(proto)
		conf, sec, err := a.Normalize(protocols.CoreInput{Protocol: proto, Config: raw}, nil, s.Env())
		if err != nil {
			return nil, err
		}
		return s.saveNamedCore(ctx, &store.Core{Name: coreName(label, proto), Protocol: proto, Config: conf, Secrets: sec, Note: "automatic: " + ip.PublicIP}, n.Name)
	})
	if err != nil {
		it.Status, it.Error = "error", errText(err)
		say("✗ %s: %s", proto, it.Error)
		return it
	}
	if !created && proto == contract.ProtoHysteria2 {
		s.sayUpgrade(ctx, ip, domain, say)
	}
	it.Core, it.CoreID, it.Created, it.Status = c.Name, c.ID, created, "pending"
	say("✓ %s: هسته «%s» (%s)", proto, c.Name, map[bool]string{true: "جدید", false: "موجود"}[created])
	return it
}

// wgSubnets: candidate WireGuard subnets (outside the IPsec/PPP pools
// 10.70–10.74).
func wgSubnets() []string {
	out := []string{"10.66.0.0/16", "10.67.0.0/16", "10.68.0.0/16", "10.69.0.0/16"}
	for i := 75; i < 100; i++ {
		out = append(out, fmt.Sprintf("10.%d.0.0/16", i))
	}
	return out
}

// provisionIPsec creates the IKEv2, XAuth or L2TP core of one IP (v1.2.0):
// an independent core bound to the IP (own strongSwan connection on its
// address, own server identity = the IP's domain or address, own
// certificate, own PSK). On the main IP the node-wide core of the kind is
// reused when there is one. XAuth and L2TP of one IP share the PSK (IKEv1).
func (s *Server) provisionIPsec(ctx context.Context, n *store.Node, ip *store.NodeIP, proto, domain, label string, say func(string, ...any)) *ProvisionItem {
	key := fmt.Sprintf("ip%d:%s", ip.ID, proto)
	it := &ProvisionItem{Key: key, Hosts: []int64{}}
	if !ip.IsMain() && !protocols.NodeHasFeature(n, protocols.FeatureIPCores) {
		it.Status, it.Error = "error", "ایجنت این نود هسته IPsec مستقل برای هر IP ندارد؛ ابتدا نود را به v1.2.0 آپدیت کنید"
		say("✗ %s: %s", proto, it.Error)
		return it
	}
	if ip.IsMain() && s.S.CoreIDByAutoKey(ctx, key) == 0 {
		// a node-wide core of this kind already serves the main IP
		cores, _ := s.S.ListCores(ctx, proto)
		for _, c := range cores {
			for _, cn := range c.Nodes {
				if cn.NodeID == n.ID && (cn.IPID == nil || *cn.IPID == ip.ID) {
					it.Core, it.CoreID, it.Status = c.Name, c.ID, "pending"
					say("✓ %s: هسته موجود «%s» روی IP اصلی", proto, c.Name)
					return it
				}
			}
		}
	}
	server := ip.PublicIP
	if domain != "" {
		server = domain
	}
	c, created, err := s.ensureCore(ctx, n, ip, key, func() (*store.Core, error) {
		in := protocols.CoreInput{Protocol: proto, Secrets: map[string]string{}}
		switch proto {
		case contract.ProtoIKEv2:
			cfg := protocols.IKEv2Config{AuthMode: "cert", ServerAddress: server, CertSource: "self"}
			if domain != "" {
				cfg.CertSource = "acme" // Let's Encrypt for the IP's own domain
			}
			raw, _ := json.Marshal(cfg)
			in.Config = raw
		case contract.ProtoIPsec, contract.ProtoL2TP:
			in.Secrets["psk"] = s.ipIKEv1PSK(ctx, n.ID, ip)
		}
		a, _ := protocols.Adapter(proto)
		conf, sec, err := a.Normalize(in, nil, s.Env())
		if err != nil {
			return nil, err
		}
		return s.saveNamedCore(ctx, &store.Core{Name: coreName(label, proto), Protocol: proto, Config: conf, Secrets: sec, Note: "automatic: " + ip.PublicIP}, n.Name)
	})
	if err != nil {
		it.Status, it.Error = "error", errText(err)
		say("✗ %s: %s", proto, it.Error)
		return it
	}
	if !created && proto == contract.ProtoIKEv2 {
		s.sayUpgrade(ctx, ip, domain, say)
	}
	it.Core, it.CoreID, it.Created, it.Status = c.Name, c.ID, created, "pending"
	extra := ""
	if proto == contract.ProtoIKEv2 && domain == "" {
		extra = "؛ بدون دامنه: گواهی خودامضا (iOS/Android بدون نصب گواهی آن را نمی‌پذیرند؛ برای IP دامنه تعریف کنید)"
	}
	say("✓ %s: هسته مستقل «%s» روی %s (%s)%s", proto, c.Name, ip.PublicIP, map[bool]string{true: "جدید", false: "موجود"}[created], extra)
	return it
}

// ipIKEv1PSK: XAuth and L2TP on one IP must use the same PSK (IKEv1 main
// mode looks the key up by address); reuse the IP's, else a new random one.
// Different IPs get independent keys.
func (s *Server) ipIKEv1PSK(ctx context.Context, nodeID int64, ip *store.NodeIP) string {
	cores, _ := s.S.ListCores(ctx, "")
	for _, c := range cores {
		if c.Protocol != contract.ProtoIPsec && c.Protocol != contract.ProtoL2TP || c.Secrets["psk"] == "" {
			continue
		}
		for _, cn := range c.Nodes {
			if cn.NodeID != nodeID {
				continue
			}
			if cn.IPID != nil && *cn.IPID == ip.ID || cn.IPID == nil && ip.IsMain() {
				return c.Secrets["psk"]
			}
		}
	}
	return auth.RandomAlnum(24)
}

// bulkHostAccess: POST /api/hosts/bulk-access {ids[], mode, group_id} —
// add/set/remove a group, Ungroup or make Public several hosts; one result
// per host. A host of a pool IP keeps the IP's rule whatever its groups
// (protocols.FilterHosts), so this never bypasses IP ownership.
func (s *Server) bulkHostAccess(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
		store.HostAccessChange
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > 1000 {
		badRequest(w, "بین ۱ تا ۱۰۰۰ هاست انتخاب کنید")
		return
	}
	res := s.S.BulkHostAccess(r.Context(), in.IDs, in.HostAccessChange)
	type item struct {
		ID    int64  `json:"id"`
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	out := []item{}
	ok := 0
	for _, id := range in.IDs {
		e := res[id]
		it := item{ID: id, OK: e == nil}
		if e != nil {
			it.Error = errText(e)
		} else {
			ok++
		}
		out = append(out, it)
	}
	s.audit(r, "hosts_bulk_access", in.Mode, fmt.Sprintf("%d/%d hosts, group %d", ok, len(in.IDs), in.GroupID))
	s.changed(r)
	writeJSON(w, 200, map[string]any{"results": out})
}

// firewallHints prints the ports the new cores listen on and the commands
// that open them in the provider's firewall (§21). The OS firewall (ufw) is
// opened by the agent; the panel holds no cloud credentials, so the cloud
// firewall (AWS security group, Hetzner Firewall) is opened by the admin.
func (s *Server) firewallHints(ctx context.Context, n *store.Node, ip *store.NodeIP, items []*ProvisionItem, say func(string, ...any)) {
	seen := map[string]bool{}
	var ports []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	for _, it := range items {
		if it.CoreID == 0 || it.Status == "error" || it.Status == "skipped" {
			continue
		}
		c, err := s.S.GetCore(ctx, it.CoreID)
		if err != nil {
			continue
		}
		for _, p := range corePorts(c) {
			add(p)
		}
	}
	if len(ports) == 0 {
		return
	}
	sort.Strings(ports)
	say("[6] فایروال: فایروال سیستم‌عامل (ufw) را ایجنت باز می‌کند؛ فایروال ارائه‌دهنده را خودتان باز کنید (پنل کلید ابری ندارد). پورت‌ها: %s", strings.Join(ports, " "))
	switch ip.Provider {
	case "aws":
		for _, p := range ports {
			port, proto, _ := strings.Cut(p, "/")
			say("    aws ec2 authorize-security-group-ingress --region %s --group-id <SECURITY_GROUP_ID> --protocol %s --port %s --cidr 0.0.0.0/0", firstNonEmptyStr(ip.Region, "<REGION>"), proto, port)
		}
	case "hetzner":
		for _, p := range ports {
			port, proto, _ := strings.Cut(p, "/")
			say("    hcloud firewall add-rule <FIREWALL> --direction in --protocol %s --port %s --source-ips 0.0.0.0/0 --source-ips ::/0", proto, port)
		}
	}
}

// corePorts: the "port/proto" a core listens on (provider firewall rules).
func corePorts(c *store.Core) []string {
	var cfg struct {
		Port int `json:"port"`
	}
	json.Unmarshal(c.Config, &cfg)
	switch c.Protocol {
	case contract.ProtoXray:
		var out []string
		for _, ib := range c.Inbounds {
			if ib.Port > 0 {
				out = append(out, strconv.Itoa(ib.Port)+"/tcp")
			}
		}
		return out
	case contract.ProtoWireGuard, contract.ProtoHysteria2:
		if cfg.Port > 0 {
			return []string{strconv.Itoa(cfg.Port) + "/udp"}
		}
	case contract.ProtoIKEv2, contract.ProtoIPsec:
		return []string{"500/udp", "4500/udp"}
	case contract.ProtoL2TP:
		return []string{"500/udp", "4500/udp", "1701/udp"}
	}
	return nil
}

func firstNonEmptyStr(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// waitCert waits (at most 3 minutes) while the node reports the Let's
// Encrypt certificate of domain as pending, then refreshes core statuses.
func (s *Server) waitCert(ctx context.Context, nodeID int64, domain string, say func(string, ...any)) {
	state := func() (string, string) {
		n, err := s.S.GetNode(ctx, nodeID)
		if err != nil || len(n.Health) == 0 {
			return "", ""
		}
		var h struct {
			Certs []contract.CertStatus `json:"certs"`
		}
		json.Unmarshal(n.Health, &h)
		st, msg := "", ""
		for _, c := range h.Certs {
			if !strings.EqualFold(c.Domain, domain) {
				continue
			}
			if c.State == "pending" || st == "" || st == "ok" && c.State == "failed" {
				st, msg = c.State, c.Error
			}
		}
		return st, msg
	}
	st, _ := state()
	if st != "pending" {
		return
	}
	say("… صدور گواهی Let's Encrypt برای %s (حداکثر ۳ دقیقه)", domain)
	deadline := time.Now().Add(3 * time.Minute)
	for st == "pending" && time.Now().Before(deadline) && ctx.Err() == nil {
		time.Sleep(4 * time.Second)
		s.Nodes.SyncNow(ctx, nodeID)
		st, _ = state()
	}
	switch st, msg := state(); st {
	case "ok":
		say("✓ گواهی معتبر Let's Encrypt برای %s صادر شد", domain)
	case "failed":
		say("✗ صدور گواهی برای %s ناموفق بود: %s", domain, msg)
	default:
		say("⚠ گواهی %s هنوز صادر نشده؛ تا آن زمان گواهی موقت (خودامضا) استفاده می‌شود", domain)
	}
	// the re-apply after the certificate updates the service status
	time.Sleep(3 * time.Second)
	s.Nodes.SyncNow(ctx, nodeID)
}

// sayUpgrade: upgradeToDomain for a re-provisioned IP, reported in the
// wizard's log.
func (s *Server) sayUpgrade(ctx context.Context, ip *store.NodeIP, domain string, say func(string, ...any)) {
	up, err := s.upgradeToDomain(ctx, ip, domain)
	if err != nil {
		say("✗ گواهی Let's Encrypt برای %s: %s", domain, errText(err))
	}
	for _, proto := range up {
		say("✓ %s: هسته از گواهی خودامضا به Let's Encrypt برای %s تغییر کرد", proto, domain)
	}
}
