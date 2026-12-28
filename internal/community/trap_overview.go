package community

import (
	"context"
	"errors"
	"time"

	"github.com/yaklang/firebreak/contracts"
)

type trapBucket struct {
	Start     int64 `json:"start"`
	Hits      int   `json:"hits"`
	Important int   `json:"important"`
}

type trapOverview struct {
	Period    string         `json:"period"`
	Geo       string         `json:"geo"`
	Places    []regionCount  `json:"places,omitempty"`
	TopPaths  []distribution `json:"topPaths"`
	Total     int            `json:"total"`
	Sources   int            `json:"sources"`
	Paths     int            `json:"paths"`
	Sessions  int            `json:"sessions"`
	Important int            `json:"important"`
	Last      int64          `json:"last"`
	Buckets   []trapBucket   `json:"buckets"`
}

func captureWindow(period string, now time.Time) (from, end, step int64, err error) {
	if period == "" {
		period = "7d"
	}
	bounds, ok := periods[period]
	if !ok {
		return 0, 0, 0, errors.New("请检查分析范围和筛选条件")
	}
	end = now.Unix() + 1
	step = bounds[1]
	if period == "7d" {
		step = 6 * 3600
	}
	return end - bounds[0]*bounds[1], end, step, nil
}

// The journal retains up to 10,000 records. Scan only the metadata once, then
// release SQLite before doing any offline lookup. No packet or report bodies.
func (s *server) trapOverview(ctx context.Context, site, period string, now time.Time) (trapOverview, error) {
	if period == "" {
		period = "7d"
	}
	out := trapOverview{Period: period}
	c := s.App.Current()
	if c.Mode != contracts.Honeypot || c.Site == "" || c.Site != site {
		return out, errors.New("请核对当前蜜罐入口")
	}
	from, end, step, err := captureWindow(period, now)
	if err != nil {
		return out, err
	}
	out.Buckets = make([]trapBucket, (end-from)/step)
	for i := range out.Buckets {
		out.Buckets[i].Start = (from + int64(i)*step) * 1000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT created, ip, session, path, important FROM trap_captures WHERE site=? AND created>=? AND created<?`, site, from, end)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type count struct{ captures, important int }
	ips := map[string]count{}
	sessions := map[string]struct{}{}
	paths := map[string]int{}
	for rows.Next() {
		var created int64
		var ip, session, path string
		var important int
		if err = rows.Scan(&created, &ip, &session, &path, &important); err != nil {
			return out, err
		}
		b := &out.Buckets[(created-from)/step]
		b.Hits++
		b.Important += important
		n := ips[ip]
		n.captures++
		n.important += important
		ips[ip] = n
		if session != "" {
			sessions[session] = struct{}{}
		}
		paths[path]++
		out.Total++
		out.Important += important
		out.Last = max(out.Last, created*1000)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	out.Sessions = len(sessions)
	out.Paths = len(paths)
	out.TopPaths = ranked(paths)
	out.TopPaths = out.TopPaths[:min(5, len(out.TopPaths))]
	out.Geo = s.insights.geoStatus()
	places := map[regionCount]*regionCount{}
	for ip, n := range ips {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		if ip != "" {
			out.Sources++
		}
		src := s.insights.locate(ip)
		k := regionCount{Country: src.Country, City: src.City, Lat: src.Latitude, Lon: src.Longitude}
		p := places[k]
		if p == nil {
			v := k
			p = &v
			places[k] = p
		}
		// Map counters mean captures and priority clues, never WAF verdicts.
		p.Requests += n.captures
		p.Hits += n.important
	}
	out.Places = rankedPlaces(places)
	return out, nil
}
