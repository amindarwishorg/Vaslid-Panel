package subscription

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/amindarwishorg/vaslid-panel/internal/protocols"
	"github.com/amindarwishorg/vaslid-panel/internal/store"
)

// Load builds a render context for a user.
func Load(ctx context.Context, s *store.Store, u *store.User) (*Context, error) {
	hosts, err := s.AccessibleHosts(ctx, u.GroupIDs)
	if err != nil {
		return nil, err
	}
	cores, err := s.ListCores(ctx, "")
	if err != nil {
		return nil, err
	}
	nodes, err := s.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	ipv, err := protocols.LoadIPView(ctx, s, cores)
	if err != nil {
		return nil, err
	}
	byID := map[int64]*store.Core{}
	for _, co := range cores {
		byID[co.ID] = co
	}
	hosts = ipv.FilterHosts(u, hosts, byID)
	// relay tunnels: endpoints of tunnelled IPs become the relay's
	if tv, err := protocols.LoadTunnels(ctx, s, ""); err == nil {
		hosts = tv.ApplyToHosts(hosts, byID, ipv)
	}
	var dedicated []string
	if s.Setting(ctx, store.SetSubShowIP) != "0" {
		if ips, err := s.UserNodeIPs(ctx, u.ID); err == nil {
			for _, ip := range ips {
				if ip.Status != store.IPAssigned {
					continue
				}
				v := ip.PublicIP
				if ip.Domain != "" {
					v += " (" + ip.Domain + ")"
				}
				dedicated = append(dedicated, v)
			}
		}
	}
	c := &Context{User: u, Hosts: hosts, Cores: map[int64]*store.Core{}, Inbounds: map[int64]*store.Inbound{}, Nodes: map[int64]*store.Node{},
		ServerName: s.Setting(ctx, store.SetServerName), Loc: s.Loc, Now: s.Now(), DedicatedIPs: dedicated}
	for _, d := range strings.Split(s.Setting(ctx, store.SetDNS), ",") {
		if d = strings.TrimSpace(d); d != "" {
			c.DNS = append(c.DNS, d)
		}
	}
	for _, co := range cores {
		c.Cores[co.ID] = co
		for _, ib := range co.Inbounds {
			c.Inbounds[ib.ID] = ib
		}
	}
	for _, n := range nodes {
		c.Nodes[n.ID] = n
	}
	return c, nil
}

// QRSVG renders text as an inline SVG QR code (generated locally, no
// external service). Dark modules of a row are merged into runs to keep the
// markup small.
func QRSVG(text string) template.HTML {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	n := code.Size
	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR"><rect x="-2" y="-2" width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n+4, n+4, n+4, n+4)
	for y := 0; y < n; y++ {
		for x := 0; x < n; {
			if !code.Black(x, y) {
				x++
				continue
			}
			run := 1
			for x+run < n && code.Black(x+run, y) {
				run++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x, y, run, run)
			x += run
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String()) // generated markup, only digits from the encoder
}

//go:embed page.html
var pageHTML string

var pageTpl = template.Must(template.New("sub").Funcs(template.FuncMap{
	"qr": QRSVG,
	"lt": func(fa, en string) L { return L{fa, en} },
	"fa": func(n int) string { return faDigits(strconv.Itoa(n)) },
	"ext": func(kind string) string {
		switch kind {
		case "wg":
			return "conf"
		case "mobileconfig-ondemand":
			return "mobileconfig (On Demand)"
		}
		return kind
	},
}).Parse(pageHTML))

// PageOptions are request facts the handler passes to RenderPage.
type PageOptions struct {
	Lang      string // initial language: "fa" (default) or "en"
	Platform  string // android|ios|windows|macos|linux|"" (orders the app list)
	AssetBase string // URL path of the brand files, e.g. /sub/_/brand/<version>
	// App: the Vaslid VPN app section (v1.3.0); nil = not shown
	App *AppSection
	// Meta: node and IP location per host ID (v1.4.0, W-34); nil = no
	// locations shown
	Meta map[int64]HostMeta
	// Device (v1.5.0): the page of an external device's own link: no
	// account reset (the user's own link manages the account)
	Device bool
}

// Location is one server location on the page: flag, "city · country" and
// how many of the user's configs are there.
type Location struct {
	Flag  string
	Place string
	Count int
}

// flagEmoji turns an ISO 3166-1 alpha-2 code into its flag ("" if invalid).
func flagEmoji(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(cc[0]-'A'), 0x1F1E6 + rune(cc[1]-'A')})
}

// placeOf is "city · country" (either may be missing).
func placeOf(m HostMeta) string {
	var p []string
	for _, v := range []string{m.City, m.Country} {
		if v = strings.TrimSpace(v); v != "" {
			p = append(p, v)
		}
	}
	return strings.Join(p, " · ")
}

// AppSection is what the subscription page shows about the Vaslid app.
type AppSection struct {
	Code      string // login code ("" = hidden or none)
	Download  bool   // a release is published and downloads are allowed
	Version   string
	Size      string
	Remaining int    // downloads left today, -1 = unlimited
	ResetAt   string // when the counter resets (display)
	CSRF      string // binds the download form to this page
	// PairURL: vaslid://pair?panel=…&code=… (opens an installed app)
	PairURL   template.URL
	TicketURL string
}

// PageData feeds the subscription page template. It holds only what the
// user may see about their own account: no admin note, keys or node data.
type PageData struct {
	Lang, Dir  string
	Username   string
	Initial    string
	ServerName string
	StatusKey  string
	Status     L
	StatusInfo L
	Allowed    bool
	OnHold     bool

	Unlimited bool
	Limit     L
	Used      L
	Remaining L
	Percent   int // 0-100, only when the quota is limited
	PercentL  L
	Level     string // ok|warn|bad (progress colour)

	TimeLeft   L
	TimeSub    L // "until <date>" or the on-hold hint
	TimeLevel  string
	StartLabel L
	StartDate  L
	Speed      L
	Devices    L
	Updated    L

	SubURL string
	// Dedicated: the user's own dedicated IPs (when the admin shows them)
	Dedicated []string
	Locations []Location // where the user's servers are (v1.4.0)
	AppName   string
	Apps      []App
	Platform  string
	Desktop   bool
	Groups    []Group
	Configs   int
	ResetURL  string
	FileBase  string
	Nonce     string
	CSRF      string

	TokensCSS template.CSS
	FontsCSS  template.CSS
	Logo      template.HTML
	Favicon   template.URL
	TouchIcon string
	App       *AppSection
}

// Group is a protocol section on the page.
type Group struct {
	Protocol string
	Title    string
	Items    []PageItem
	Kind     string // link|wireguard|text|ikev2
}

// PageItem is an Item with the English variants of its texts.
type PageItem struct {
	Item
	TextEn  string
	NotesL  []L
	AddrStr string
	Flag    string // location of the server (v1.4.0)
	Place   string
	SecL    L      // honest security label
	SecLvl  string // ok|warn|bad
}

// securityL labels Item.Security for people (never shows more than the
// link really provides).
var securityL = map[string]struct {
	L
	lvl string
}{
	"tls":       {L{"TLS (گواهی معتبر)", "TLS (verified certificate)"}, "ok"},
	"reality":   {L{"REALITY", "REALITY"}, "ok"},
	"pinned":    {L{"TLS خودامضا (با pin)", "Self-signed TLS (pinned)"}, "warn"},
	"insecure":  {L{"TLS بدون بررسی گواهی (ناامن)", "TLS without certificate check (insecure)"}, "bad"},
	"none":      {L{"بدون TLS", "No TLS"}, "bad"},
	"ss":        {L{"رمزنگاری Shadowsocks", "Shadowsocks encryption"}, "ok"},
	"wireguard": {L{"رمزنگاری WireGuard", "WireGuard encryption"}, "ok"},
	"ipsec":     {L{"رمزنگاری IPsec", "IPsec encryption"}, "ok"},
}

var groupOrder = []struct{ proto, title, kind string }{
	{"vless", "VLESS", "link"}, {"vmess", "VMess", "link"}, {"trojan", "Trojan", "link"}, {"shadowsocks", "Shadowsocks", "link"},
	{"hysteria2", "Hysteria2", "link"}, {"wireguard", "WireGuard", "wireguard"}, {"ikev2", "IKEv2", "ikev2"},
	{"l2tp", "L2TP/IPsec", "text"}, {"ipsec", "IPsec Xauth", "text"},
}

var statusL = map[string]L{
	store.StatusActive:   {"فعال", "Active"},
	store.StatusOnHold:   {"در انتظار اولین اتصال", "On hold"},
	store.StatusLimited:  {"حجم تمام شده", "Quota used up"},
	store.StatusExpired:  {"منقضی شده", "Expired"},
	store.StatusDisabled: {"غیرفعال", "Disabled"},
}

var statusInfo = map[string]L{
	store.StatusOnHold:   {"اشتراک شما با اولین اتصال فعال می‌شود و زمان از همان لحظه شمرده می‌شود.", "Your plan starts with your first connection; the time counts from then."},
	store.StatusLimited:  {"حجم اشتراک شما تمام شده است. برای تمدید با پشتیبانی تماس بگیرید.", "Your data quota is used up. Contact support to renew."},
	store.StatusExpired:  {"زمان اشتراک شما به پایان رسیده است. برای تمدید با پشتیبانی تماس بگیرید.", "Your plan has expired. Contact support to renew."},
	store.StatusDisabled: {"اشتراک شما غیرفعال است. برای اطلاعات بیشتر با پشتیبانی تماس بگیرید.", "Your subscription is disabled. Contact support for details."},
}

// pathOf returns the path of an absolute URL: links on the page are
// relative so they work on whichever host the visitor used.
func pathOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return u.EscapedPath()
	}
	return raw
}

// RenderPage renders the HTML subscription page.
func (c *Context) RenderPage(subURL, nonce, csrf string, opts ...PageOptions) ([]byte, error) {
	var o PageOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	u := c.User
	loc := c.Loc
	if loc == nil {
		loc = time.UTC
	}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	d := PageData{Lang: "fa", Dir: "rtl", Username: u.Username, StatusKey: u.Status, Status: statusL[u.Status], StatusInfo: statusInfo[u.Status],
		Allowed: store.Allowed(u.Status), OnHold: u.Status == store.StatusOnHold, Used: pageBytes(u.UsedBytes),
		SubURL: subURL, Platform: o.Platform, Nonce: nonce, CSRF: csrf, Updated: pageDateTime(now.In(loc))}
	if d.Status.Empty() {
		d.Status = L{u.Status, u.Status}
	}
	for _, r := range u.Username {
		d.Initial = strings.ToUpper(string(r))
		break
	}
	if o.Lang == "en" {
		d.Lang, d.Dir = "en", "ltr"
	}
	if c.ServerName != "" && !strings.EqualFold(c.ServerName, "vaslid") {
		d.ServerName = c.ServerName
	}
	d.AppName = c.ServerName
	if d.AppName == "" {
		d.AppName = "Vaslid"
	}
	d.AppName += " - " + u.Username
	switch o.Platform {
	case "windows", "macos", "linux":
		d.Desktop = true
	}
	base := pathOf(subURL)
	d.ResetURL, d.FileBase = base+"/reset", base+"/file"
	if o.Device {
		d.ResetURL = ""
	}
	if o.App != nil {
		a := *o.App
		a.TicketURL = base + "/app/ticket"
		d.App = &a
	}
	asset := o.AssetBase
	if asset == "" {
		asset = base
		if i := strings.LastIndex(base, "/"); i >= 0 {
			asset = base[:i]
		}
		asset += "/" + BrandAssetsDir + "/" + BrandVersion()
	}
	d.TokensCSS, d.FontsCSS = brandCSS(asset)
	d.Logo, d.Favicon, d.TouchIcon = brandLogo(), brandFavicon(), asset+"/logo/apple-touch-icon.png"

	// Quota
	if u.DataLimit > 0 {
		rem := u.DataLimit - u.UsedBytes
		if rem < 0 {
			rem = 0
		}
		d.Limit, d.Remaining = pageBytes(u.DataLimit), pageBytes(rem)
		d.Percent = int(u.UsedBytes * 100 / u.DataLimit)
		if d.Percent > 100 {
			d.Percent = 100
		}
		d.PercentL = num(int64(d.Percent))
		if u.UsedBytes > 0 && d.Percent == 0 {
			d.PercentL = L{"کمتر از ۱", "<1"}
		}
		d.Level = "ok"
		if d.Percent >= 90 {
			d.Level = "bad"
		} else if d.Percent >= 70 {
			d.Level = "warn"
		}
	} else {
		d.Unlimited = true
		d.Limit, d.Remaining = L{"نامحدود", "Unlimited"}, L{"نامحدود", "Unlimited"}
	}

	// Time
	d.TimeLevel = "ok"
	switch {
	case u.ExpireAt != nil:
		exp := time.Unix(*u.ExpireAt, 0).In(loc)
		ed := pageDate(exp)
		left := exp.Sub(now)
		switch {
		case left <= 0:
			d.TimeLeft, d.TimeLevel = L{"تمام شده", "Ended"}, "bad"
			d.TimeSub = L{"در " + ed.Fa, "on " + ed.En}
		case left < 48*time.Hour:
			h := int64(left.Hours())
			d.TimeLeft, d.TimeLevel = L{faDigits(strconv.FormatInt(h, 10)) + " ساعت", plural(h, "hour", "hours")}, "bad"
			d.TimeSub = L{"تا " + ed.Fa, "until " + ed.En}
		default:
			days := int64(DaysLeft(u, now))
			d.TimeLeft = L{faDigits(strconv.FormatInt(days, 10)) + " روز", plural(days, "day", "days")}
			if days <= 3 {
				d.TimeLevel = "warn"
			}
			d.TimeSub = L{"تا " + ed.Fa, "until " + ed.En}
		}
	case u.OnHold && u.ActivatedAt == nil:
		days := int64(u.OnHoldDays)
		d.TimeLeft = L{faDigits(strconv.FormatInt(days, 10)) + " روز", plural(days, "day", "days")}
		d.TimeSub = L{"از اولین اتصال", "from the first connection"}
	default:
		d.TimeLeft = L{"بدون انقضا", "No expiry"}
	}
	if u.ActivatedAt != nil {
		d.StartLabel, d.StartDate = L{"شروع", "Started"}, pageDate(time.Unix(*u.ActivatedAt, 0).In(loc))
	} else if u.CreatedAt > 0 {
		d.StartLabel, d.StartDate = L{"تاریخ ساخت", "Created"}, pageDate(time.Unix(u.CreatedAt, 0).In(loc))
	}
	if u.SpeedLimitMbps > 0 {
		s := strconv.Itoa(u.SpeedLimitMbps)
		d.Speed = L{faDigits(s) + " مگابیت بر ثانیه", s + " Mbps"}
	}
	if u.DeviceLimit > 0 {
		n := int64(u.DeviceLimit)
		d.Devices = L{faDigits(strconv.FormatInt(n, 10)) + " دستگاه", plural(n, "device", "devices")}
	}

	d.Apps = pageApps(subURL, d.AppName, o.Platform)
	d.Dedicated = c.DedicatedIPs

	// Configs: only while the account may connect (as before).
	if d.Allowed {
		items := c.Build()
		locIdx := map[string]int{}
		for _, g := range groupOrder {
			grp := Group{Protocol: g.proto, Title: g.title, Kind: g.kind}
			for _, it := range items {
				if it.Protocol != g.proto {
					continue
				}
				pi := PageItem{Item: it, TextEn: textEn.Replace(it.Text), AddrStr: it.Address}
				if sl, ok := securityL[it.Security]; ok {
					pi.SecL, pi.SecLvl = sl.L, sl.lvl
				}
				if it.Port > 0 {
					pi.AddrStr = net.JoinHostPort(it.Address, strconv.Itoa(it.Port))
				}
				if m, ok := o.Meta[it.HostID]; ok {
					pi.Flag, pi.Place = flagEmoji(m.CountryCode), placeOf(m)
					if pi.Place != "" {
						key := pi.Flag + "|" + pi.Place
						if i, seen := locIdx[key]; seen {
							d.Locations[i].Count++
						} else {
							locIdx[key] = len(d.Locations)
							d.Locations = append(d.Locations, Location{Flag: pi.Flag, Place: pi.Place, Count: 1})
						}
					}
				}
				for _, n := range it.Notes {
					en := noteEn[n]
					if en == "" {
						en = n
					}
					pi.NotesL = append(pi.NotesL, L{n, en})
				}
				grp.Items = append(grp.Items, pi)
			}
			if len(grp.Items) > 0 {
				d.Groups = append(d.Groups, grp)
				d.Configs += len(grp.Items)
			}
		}
	}
	var b bytes.Buffer
	if err := pageTpl.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
