package policy

import (
	"errors"
	"maps"
)

// SecVecActions is an explicit, optional inline request decision. A missing
// directive (including old senders) never grants enforcement authority.
const SecVecActionCapability = "secvec-request/v1"

type SecVecActions struct {
	Revision int64          `json:"revision"`
	Default  int            `json:"default"`
	Source   string         `json:"source"`
	Sites    map[string]int `json:"sites,omitempty"`
}

type SecVecDecision struct {
	Revision int64  `json:"revision"`
	Source   string `json:"source"`
	MinTier  int    `json:"minTier"`
	Eligible bool   `json:"eligible"`
}

func (a *SecVecActions) CloneChecked() (*SecVecActions, error) {
	if a == nil {
		return nil, nil
	}
	invalid := errors.New("invalid SecVec request decision")
	if a.Revision < 1 || a.Default < 0 || a.Default > 4 || len(a.Sites) > 1024 || (a.Source != "global" && a.Source != "node") {
		return nil, invalid
	}
	next := *a
	next.Sites = maps.Clone(a.Sites)
	for host, v := range next.Sites {
		if !ValidAccessHost(host) || v < 0 || v > 4 {
			return nil, invalid
		}
	}
	return &next, nil
}

func (a *SecVecActions) ForHost(host string) (int, string) {
	if a == nil {
		return 0, ""
	}
	host = CanonicalHost(host)
	if !ValidAccessHost(host) {
		return 0, ""
	}
	if v, ok := a.Sites[host]; ok {
		return v, "site"
	}
	return a.Default, a.Source
}

// Do not interpret unknown, benign or response-only labels as a request tier.
func SecVecRank(tier string) int {
	switch tier {
	case "T1_LowNoise":
		return 1
	case "T2_Review":
		return 2
	case "T3_High":
		return 3
	case "T4_Critical":
		return 4
	}
	return 0
}
