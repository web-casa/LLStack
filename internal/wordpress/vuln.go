package wordpress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

// DefaultWordfenceFeedURL is the public Wordfence Intelligence v2 production feed.
const DefaultWordfenceFeedURL = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/production"

const maxVulnFeedBytes = 256 << 20 // 256 MiB streaming safety cap

type wfVulnEntry struct {
	ID         string       `json:"id"`
	Title      string       `json:"title"`
	CVE        string       `json:"cve"`
	References []string     `json:"references"`
	CVSS       wfCVSS       `json:"cvss"`
	Software   []wfSoftware `json:"software"`
}

type wfCVSS struct {
	Score  float64 `json:"score"`
	Rating string  `json:"rating"`
}

type wfSoftware struct {
	Type             string                       `json:"type"`
	Slug             string                       `json:"slug"`
	PatchedVersions  []string                     `json:"patched_versions"`
	AffectedVersions map[string]wfVersionBoundary `json:"affected_versions"`
}

type wfVersionBoundary struct {
	FromVersion   string `json:"from_version"`
	FromInclusive bool   `json:"from_inclusive"`
	ToVersion     string `json:"to_version"`
	ToInclusive   bool   `json:"to_inclusive"`
}

// VulnerabilityStatus summarizes the locally cached Wordfence CVE database.
type VulnerabilityStatus struct {
	Count       int    `json:"count"`
	LastUpdated string `json:"last_updated"`
	Source      string `json:"source"`
}

// VulnerabilityStatus returns cached vulnerability database metadata.
func (s *Service) VulnerabilityStatus(ctx context.Context) (VulnerabilityStatus, error) {
	count, lastUpdated, err := s.st.CountWPVulnerabilities(ctx)
	if err != nil {
		return VulnerabilityStatus{}, err
	}
	return VulnerabilityStatus{
		Count:       count,
		LastUpdated: lastUpdated,
		Source:      "Wordfence Intelligence v2",
	}, nil
}

// SyncVulnerabilities downloads and indexes the Wordfence Intelligence v2
// production vulnerability feed into SQLite (wp_vulnerabilities).
func (s *Service) SyncVulnerabilities(ctx context.Context, actor string) (VulnerabilityStatus, error) {
	feedURL := s.vulnFeedURL
	if feedURL == "" {
		feedURL = DefaultWordfenceFeedURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return VulnerabilityStatus{}, err
	}
	req.Header.Set("User-Agent", "LLStack-Panel/2.0")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return VulnerabilityStatus{}, fmt.Errorf("fetch wordfence feed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return VulnerabilityStatus{}, fmt.Errorf("wordfence feed returned HTTP %d", resp.StatusCode)
	}

	// Stream-decode top-level JSON object { "<id>": { ... } } to avoid buffering
	// the entire multi-tens-of-MB Wordfence feed in RAM at once.
	limited := io.LimitReader(resp.Body, maxVulnFeedBytes+1)
	dec := json.NewDecoder(limited)
	tok, err := dec.Token()
	if err != nil {
		return VulnerabilityStatus{}, fmt.Errorf("parse wordfence feed header: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return VulnerabilityStatus{}, fmt.Errorf("wordfence feed must be a JSON object")
	}

	items := make([]store.WPVulnerability, 0, 1024)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return VulnerabilityStatus{}, fmt.Errorf("read wordfence entry key: %w", err)
		}
		key, _ := kTok.(string)
		var entry wfVulnEntry
		if err := dec.Decode(&entry); err != nil {
			return VulnerabilityStatus{}, fmt.Errorf("decode wordfence entry %q: %w", key, err)
		}
		entryID := entry.ID
		if entryID == "" {
			entryID = key
		}
		refURL := ""
		if len(entry.References) > 0 {
			refURL = entry.References[0]
		}
		severity := normalizeSeverity(entry.CVSS.Rating, entry.CVSS.Score)
		for idx, sw := range entry.Software {
			swType := strings.ToLower(strings.TrimSpace(sw.Type))
			slug := strings.ToLower(strings.TrimSpace(sw.Slug))
			if swType != "core" && swType != "plugin" && swType != "theme" {
				continue
			}
			if swType == "core" && slug == "" {
				slug = "wordpress"
			}
			if slug == "" || len(sw.AffectedVersions) == 0 {
				// Skip software entries with no version bounds to avoid wildcard false positives.
				continue
			}
			patched := strings.Join(sw.PatchedVersions, ",")
			rIdx := 0
			for _, rng := range sw.AffectedVersions {
				fromSpec := formatBound(rng.FromVersion, rng.FromInclusive, true)
				toSpec := formatBound(rng.ToVersion, rng.ToInclusive, false)
				items = append(items, store.WPVulnerability{
					ID:              fmt.Sprintf("%s:%d:%d", entryID, idx, rIdx),
					SoftwareType:    swType,
					Slug:            slug,
					Title:           entry.Title,
					CVE:             entry.CVE,
					CVSSScore:       entry.CVSS.Score,
					Severity:        severity,
					AffectedFrom:    fromSpec,
					AffectedTo:      toSpec,
					PatchedVersions: patched,
					ReferenceURL:    refURL,
				})
				rIdx++
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return VulnerabilityStatus{}, fmt.Errorf("parse wordfence feed trailer: %w", err)
	}

	if err := s.st.ReplaceWPVulnerabilities(ctx, items); err != nil {
		return VulnerabilityStatus{}, fmt.Errorf("persist wordfence vulnerabilities: %w", err)
	}

	st, err := s.VulnerabilityStatus(ctx)
	if err != nil {
		return VulnerabilityStatus{}, err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "wp.vuln_sync",
			Target: "wordfence",
			Result: "success",
			Extra:  map[string]any{"count": st.Count},
		})
	}
	return st, nil
}

func formatBound(ver string, inclusive, isLower bool) string {
	ver = strings.TrimSpace(ver)
	if ver == "" || ver == "*" {
		return "*"
	}
	if isLower {
		if inclusive {
			return ">=" + ver
		}
		return ">" + ver
	}
	if inclusive {
		return "<=" + ver
	}
	return "<" + ver
}

func normalizeSeverity(rating string, score float64) string {
	r := strings.ToLower(strings.TrimSpace(rating))
	switch r {
	case "critical", "high", "medium", "low":
		return r
	}
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

// IsVersionAffected checks whether an installed WordPress core/plugin/theme
// version falls within [affectedFrom, affectedTo] using numeric version comparison.
func IsVersionAffected(installed, affectedFrom, affectedTo string) bool {
	installed = strings.TrimSpace(installed)
	if installed == "" {
		return false
	}
	from := strings.TrimSpace(affectedFrom)
	to := strings.TrimSpace(affectedTo)

	if from != "" && from != "*" {
		inclusive := true
		ver := from
		if strings.HasPrefix(from, ">=") {
			ver = strings.TrimPrefix(from, ">=")
		} else if strings.HasPrefix(from, ">") {
			inclusive = false
			ver = strings.TrimPrefix(from, ">")
		}
		cmp := compareVersions(installed, ver)
		if inclusive && cmp < 0 {
			return false
		}
		if !inclusive && cmp <= 0 {
			return false
		}
	}

	if to != "" && to != "*" {
		inclusive := true
		ver := to
		if strings.HasPrefix(to, "<=") {
			ver = strings.TrimPrefix(to, "<=")
		} else if strings.HasPrefix(to, "<") {
			inclusive = false
			ver = strings.TrimPrefix(to, "<")
		}
		cmp := compareVersions(installed, ver)
		if inclusive && cmp > 0 {
			return false
		}
		if !inclusive && cmp >= 0 {
			return false
		}
	}
	return true
}

func compareVersions(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func parseVersionParts(v string) []int {
	// Strip prerelease suffix (-beta1, +meta) and leading 'v'.
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+ "); idx >= 0 {
		v = v[:idx]
	}
	raw := strings.Split(v, ".")
	parts := make([]int, 0, len(raw))
	for _, s := range raw {
		n, err := strconv.Atoi(s)
		if err != nil {
			// Extract leading digits if mixed like "1a".
			digits := ""
			for _, ch := range s {
				if ch >= '0' && ch <= '9' {
					digits += string(ch)
				} else {
					break
				}
			}
			n, _ = strconv.Atoi(digits)
		}
		parts = append(parts, n)
	}
	return parts
}
