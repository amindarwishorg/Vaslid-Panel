package subscription

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/amindarwishorg/vaslid-panel/internal/jalali"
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
	c := &Context{User: u, Hosts: hosts, Cores: map[int64]*store.Core{}, Inbounds: map[int64]*store.Inbound{}, Nodes: map[int64]*store.Node{},
		ServerName: s.Setting(ctx, store.SetServerName), Loc: s.Loc, Now: s.Now()}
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

// QRSVG renders text as an inline SVG QR code.
func QRSVG(text string) template.HTML {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return ""
	}
	n := code.Size
	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR"><rect x="-2" y="-2" width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n+4, n+4, n+4, n+4)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x, y)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String())
}

//go:embed page.html
var pageHTML string

var pageTpl = template.Must(template.New("sub").Funcs(template.FuncMap{
	"qr":    QRSVG,
	"bytes": HumanBytes,
	"upper": strings.ToUpper,
}).Parse(pageHTML))

// PageData feeds the subscription page template.
type PageData struct {
	User       *store.User
	Status     string
	StatusKey  string
	Used       string
	Remaining  string
	Limit      string
	Percent    int
	DaysLeft   string
	ExpireDate string
	SubURL     string
	Groups     []Group
	ResetURL   string
	FileBase   string
	Nonce      string
	CSRF       string
	OnHold     bool
}

// Group is a protocol section on the page.
type Group struct {
	Protocol string
	Title    string
	Items    []Item
	Kind     string // link|wireguard|text|ikev2
}

var groupOrder = []struct{ proto, title, kind string }{
	{"vless", "VLESS", "link"}, {"vmess", "VMess", "link"}, {"trojan", "Trojan", "link"}, {"shadowsocks", "Shadowsocks", "link"},
	{"hysteria2", "Hysteria2", "link"}, {"wireguard", "WireGuard", "wireguard"}, {"ikev2", "IKEv2", "ikev2"},
	{"l2tp", "L2TP/IPsec", "text"}, {"ipsec", "IPsec Xauth", "text"}, {"pptp", "PPTP", "text"},
}

// RenderPage renders the HTML subscription page.
func (c *Context) RenderPage(subURL, nonce, csrf string) ([]byte, error) {
	u := c.User
	d := PageData{User: u, StatusKey: u.Status, Status: statusFA[u.Status], Used: HumanBytes(u.UsedBytes), SubURL: subURL,
		ResetURL: subURL + "/reset", FileBase: subURL + "/file", Nonce: nonce, CSRF: csrf, OnHold: u.Status == store.StatusOnHold}
	if u.DataLimit > 0 {
		rem := u.DataLimit - u.UsedBytes
		if rem < 0 {
			rem = 0
		}
		d.Limit, d.Remaining = HumanBytes(u.DataLimit), HumanBytes(rem)
		d.Percent = int(u.UsedBytes * 100 / u.DataLimit)
		if d.Percent > 100 {
			d.Percent = 100
		}
	} else {
		d.Limit, d.Remaining = "نامحدود", "نامحدود"
	}
	if dl := DaysLeft(u, c.Now); dl >= 0 {
		d.DaysLeft = fmt.Sprintf("%d روز", dl)
		if u.ExpireAt != nil {
			left := time.Unix(*u.ExpireAt, 0).Sub(c.Now)
			if left > 0 && left < 48*time.Hour {
				d.DaysLeft = fmt.Sprintf("%d ساعت", int(left.Hours()))
			}
		}
	} else {
		d.DaysLeft = "نامحدود"
	}
	if u.ExpireAt != nil {
		d.ExpireDate = jalali.Format(time.Unix(*u.ExpireAt, 0).In(c.Loc))
	}
	items := c.Build()
	if store.Allowed(u.Status) {
		for _, g := range groupOrder {
			grp := Group{Protocol: g.proto, Title: g.title, Kind: g.kind}
			for _, it := range items {
				if it.Protocol == g.proto {
					grp.Items = append(grp.Items, it)
				}
			}
			if len(grp.Items) > 0 {
				d.Groups = append(d.Groups, grp)
			}
		}
	}
	var b bytes.Buffer
	if err := pageTpl.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
