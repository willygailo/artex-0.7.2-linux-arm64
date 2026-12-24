package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

var (
	blockedAgentCIDRs = parseCIDRList([]string{
		"0.0.0.0/8",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"169.254.169.254/32",
		"::/128",
		"::1/128",
		"fe80::/10",
	})
)

func parseCIDRList(raw []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// validateAgentScopeCIDR rejects overly broad agent-added CIDRs and sensitive
// loopback, unspecified, link-local, and cloud metadata ranges.
func validateAgentScopeCIDR(ip net.IP, ipnet *net.IPNet) error {
	ones, bits := ipnet.Mask.Size()
	if bits == 32 && ones < 24 {
		return fmt.Errorf("agent scope CIDR %s is too broad (minimum IPv4 prefix is /24)", ipnet.String())
	}
	if bits == 128 && ones < 64 {
		return fmt.Errorf("agent scope CIDR %s is too broad (minimum IPv6 prefix is /64)", ipnet.String())
	}
	if ip == nil {
		ip = ipnet.IP
	}
	for _, blk := range blockedAgentCIDRs {
		if blk.Contains(ip) || blk.Contains(ipnet.IP) {
			return fmt.Errorf("agent scope target %s falls in restricted range %s", ipnet.String(), blk.String())
		}
	}
	return nil
}

// UpdateFindingVerification updates an existing finding node's verification state
// and metadata in place without creating a duplicate finding record.
func (s *ExplorationStore) UpdateFindingVerification(ctx context.Context, findingNodeID int64, state, verifiedBy, note string) (*Node, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("exploration store unavailable")
	}
	norm := strings.ToLower(strings.TrimSpace(state))
	switch norm {
	case "confirmed", "refuted", "false_positive", "inconclusive", "unverified":
	default:
		return nil, fmt.Errorf("invalid verification state %q (want confirmed|refuted|false_positive|inconclusive)", state)
	}
	node, err := s.GetNode(findingNodeID)
	if err != nil {
		return nil, err
	}
	if node == nil || node.Kind != "finding" {
		return nil, fmt.Errorf("finding node #%d not found", findingNodeID)
	}
	var payload map[string]any
	if len(node.Payload) > 0 {
		_ = json.Unmarshal(node.Payload, &payload)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	payload["verification_state"] = norm
	if strings.TrimSpace(verifiedBy) != "" {
		payload["verified_by"] = strings.TrimSpace(verifiedBy)
	}
	if strings.TrimSpace(note) != "" {
		payload["verification_note"] = strings.TrimSpace(note)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE exploration_nodes SET payload=$1::jsonb, updated_at=NOW() WHERE id=$2 AND exploration_id=$3`,
		string(raw), findingNodeID, s.expID,
	); err != nil {
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx,
		`UPDATE findings SET verification_state=$1, verified_by=CASE WHEN $2<>'' THEN $2 ELSE verified_by END,
		   false_positive_reason=CASE WHEN $1 IN ('refuted','false_positive') AND $3<>'' THEN $3 ELSE false_positive_reason END,
		   updated_at=NOW()
		 WHERE node_id=$4`,
		norm, strings.TrimSpace(verifiedBy), strings.TrimSpace(note), findingNodeID,
	)
	node.Payload = raw
	return node, nil
}
