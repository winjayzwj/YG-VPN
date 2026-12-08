package main

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"ygvpn/windows/profiles"
)

type groupView struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	All    []string `json:"all" yaml:"proxies"`
	Hidden bool     `json:"hidden,omitempty"`
}

type preview struct {
	ID           string            `json:"id"`
	PrimaryGroup string            `json:"primaryGroup"`
	Proxies      []string          `json:"proxies"`
	Groups       []groupView       `json:"groups"`
	Rules        []string          `json:"rules"`
	Selections   map[string]string `json:"selections"`
}

func (d *desktop) preview() (preview, error) {
	p := preview{ID: d.lib.Selected, Groups: []groupView{}, Proxies: []string{}, Rules: []string{}, Selections: map[string]string{}}
	if p.ID == "" {
		return p, nil
	}
	b, err := d.raw(d.lib, p.ID)
	if err != nil {
		return p, err
	}
	opts := d.lib.Settings
	opts.ControlPlaneURL = d.account.ServerURL()
	result, err := profiles.Compile(b, opts)
	if err != nil {
		return p, err
	}
	defer clear(result.Config)
	for _, name := range result.Groups {
		g := result.GroupDetails[name]
		p.Groups = append(p.Groups, groupView{Name: name, Type: g.Type, All: g.All, Hidden: g.Hidden})
	}
	p.Proxies, p.Rules, p.PrimaryGroup = result.Proxies, result.Rules, result.PrimaryGroup
	p.Selections, err = d.engine.OfflineSelections(p.ID)
	return p, err
}

func (d *desktop) previewRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/preview", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		p, err := d.preview()
		reply(w, p, err)
	})
	m.HandleFunc("POST /api/preview/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ ID, Group, Proxy string }
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		p, err := d.preview()
		if err != nil {
			reply(w, nil, err)
			return
		}
		if d.engine.Status().Running || p.ID == "" || req.ID != p.ID {
			reply(w, nil, errors.New("线路已切换，请刷新"))
			return
		}
		for _, g := range p.Groups {
			if g.Type == "select" && g.Name == req.Group && slices.Contains(g.All, req.Proxy) {
				reply(w, nil, d.engine.SaveOfflineSelection(p.ID, req.Group, req.Proxy))
				return
			}
		}
		reply(w, nil, errors.New("成员不属于可手动选择的代理组"))
	})
	m.HandleFunc("POST /api/policy/import", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Content string }
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		p, err := profiles.ImportPolicy([]byte(req.Content))
		reply(w, p, err)
	})
}

func (d *desktop) bulk(input sourceInput) (any, error) {
	items, err := profiles.SplitNodes([]byte(input.Content))
	if err != nil {
		return nil, err
	}
	next := d.lib
	next.Entries = slices.Clone(next.Entries)
	if len(items)+len(next.Entries) > 512 {
		return nil, errors.New("本地节点数量超过上限")
	}
	batchID, err := newID()
	if err != nil {
		return nil, err
	}
	batchName := displayName(input.Name)
	if batchName == "" {
		batchName = "Clash · " + time.Now().Format("2006-01-02 15:04")
	}
	for _, item := range items {
		id, err := newID()
		if err != nil {
			return nil, err
		}
		e := entry{ID: id, Groups: item.Groups, BatchID: batchID, BatchName: batchName, Name: displayName(item.Name), Data: string(item.Data), Kind: "ygnode", Updated: time.Now()}
		next.Entries = append(next.Entries, e)
		if next.Selected == "" {
			next.Selected = id
		}
	}
	skipped := 0
	if input.ImportRules {
		p, err := profiles.ImportPolicy([]byte(input.Content))
		if err != nil {
			return nil, err
		}
		next.Settings.RuleSource = "clashSnapshot"
		next.Settings.PolicyRules = p.Rules
		skipped = p.SkippedRuleSets
	}
	return map[string]int{"count": len(items), "skippedRuleSets": skipped}, d.apply(next, input.ImportRules)
}
