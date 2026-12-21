package priv

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultRTReportDir is the standard OpenLiteSpeed runtime report directory.
	DefaultRTReportDir = "/tmp/lshttpd"
	// MaxRTReportFiles caps how many .rtreport* files are inspected per snapshot.
	MaxRTReportFiles = 64
	// MaxRTReportBytes caps the maximum size accepted for a single .rtreport* file (1 MiB).
	MaxRTReportBytes int64 = 1 << 20
	// maxRTReportLines caps the number of lines parsed from a single .rtreport* file.
	maxRTReportLines = 4096
	// RTReportStaleAge is the maximum age before a worker report is skipped as stale.
	RTReportStaleAge = 30 * time.Second

	maxRTFloat = 1e12
)

var (
	// defaultSHMRTReportDirs lists standard OLS SHM status directories when
	// /tmp/lshttpd/.rtreport* are symlinks.
	defaultSHMRTReportDirs = []string{
		"/dev/shm/ols/status",
		"/dev/shm/lsws/status",
	}

	ErrRTReportUnavailable = errors.New("rtreport directory unavailable")
)

// RTReqRate holds request rate and cache-hit metrics from a REQ_RATE line.
// For the global summary (REQ_RATE []), VHost is empty.
type RTReqRate struct {
	VHost                  string  `json:"vhost,omitempty"`
	ReqProcessing          uint64  `json:"req_processing"`
	ReqPerSec              float64 `json:"req_per_sec"`
	TotReqs                uint64  `json:"tot_reqs"`
	PubCacheHitsPerSec     float64 `json:"pub_cache_hits_per_sec"`
	TotalPubCacheHits      uint64  `json:"total_pub_cache_hits"`
	PrivateCacheHitsPerSec float64 `json:"private_cache_hits_per_sec"`
	TotalPrivateCacheHits  uint64  `json:"total_private_cache_hits"`
	StaticHitsPerSec       float64 `json:"static_hits_per_sec"`
	TotalStaticHits        uint64  `json:"total_static_hits"`
}

// RTExtApp holds external application pool metrics from an EXTAPP line.
type RTExtApp struct {
	Type       string  `json:"type"`
	VHost      string  `json:"vhost,omitempty"`
	Name       string  `json:"name"`
	CMaxConn   uint64  `json:"cmax_conn"`
	EMaxConn   uint64  `json:"emax_conn"`
	PoolSize   uint64  `json:"pool_size"`
	InUseConn  uint64  `json:"inuse_conn"`
	IdleConn   uint64  `json:"idle_conn"`
	WaitQDepth uint64  `json:"waitq_depth"`
	ReqPerSec  float64 `json:"req_per_sec"`
	TotReqs    uint64  `json:"tot_reqs"`
}

// RTReportSnapshot represents an aggregated, sampled view across valid OLS
// worker .rtreport* files.
type RTReportSnapshot struct {
	Available       bool        `json:"available"`
	Status          string      `json:"status"`
	Sampled         bool        `json:"sampled"`
	WorkerFiles     int         `json:"worker_files"`
	StaleFiles      int         `json:"stale_files"`
	IncompleteFiles int         `json:"incomplete_files"`
	TruncatedFiles  bool        `json:"truncated_files,omitempty"`
	CollectedAt     time.Time   `json:"collected_at"`
	Version         string      `json:"version,omitempty"`
	Uptime          string      `json:"uptime,omitempty"`
	BPSIn           uint64      `json:"bps_in"`
	BPSOut          uint64      `json:"bps_out"`
	SSLBPSIn        uint64      `json:"ssl_bps_in"`
	SSLBPSOut       uint64      `json:"ssl_bps_out"`
	MaxConn         uint64      `json:"max_conn"`
	MaxSSLConn      uint64      `json:"max_ssl_conn"`
	PlainConn       uint64      `json:"plain_conn"`
	AvailConn       uint64      `json:"avail_conn"`
	IdleConn        uint64      `json:"idle_conn"`
	SSLConn         uint64      `json:"ssl_conn"`
	AvailSSL        uint64      `json:"avail_ssl"`
	GlobalReqRate   RTReqRate   `json:"global_req_rate"`
	VHostRates      []RTReqRate `json:"vhost_rates"`
	ExtApps         []RTExtApp  `json:"ext_apps"`
}

type rtReportParsed struct {
	version    string
	uptime     string
	bpsIn      uint64
	bpsOut     uint64
	sslBPSIn   uint64
	sslBPSOut  uint64
	maxConn    uint64
	maxSSLConn uint64
	plainConn  uint64
	availConn  uint64
	idleConn   uint64
	sslConn    uint64
	availSSL   uint64
	globalRate RTReqRate
	hasGlobal  bool
	vhostRates []RTReqRate
	extApps    []RTExtApp
}

type extAppKey struct {
	typ   string
	vhost string
	name  string
}

func isRTReportName(name string) bool {
	if name == ".rtreport" {
		return true
	}
	if !strings.HasPrefix(name, ".rtreport.") {
		return false
	}
	suffix := strings.TrimPrefix(name, ".rtreport.")
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

func compareRTNames(a, b string) bool {
	if a == ".rtreport" {
		return b != ".rtreport"
	}
	if b == ".rtreport" {
		return false
	}
	na, erra := strconv.ParseUint(strings.TrimPrefix(a, ".rtreport."), 10, 64)
	nb, errb := strconv.ParseUint(strings.TrimPrefix(b, ".rtreport."), 10, 64)
	if erra == nil && errb == nil && na != nb {
		return na < nb
	}
	return a < b
}

func hasEOFSentinel(data []byte) bool {
	trimmed := bytes.TrimRight(data, " \t\r\n")
	if len(trimmed) == 0 {
		return false
	}
	lastNL := bytes.LastIndexByte(trimmed, '\n')
	lastLine := trimmed
	if lastNL >= 0 {
		lastLine = trimmed[lastNL+1:]
	}
	return string(bytes.TrimSpace(lastLine)) == "EOF"
}

// ParseRTReport parses a single complete .rtreport payload into an RTReportSnapshot.
// Returns (snapshot, false) when the EOF sentinel is missing.
func ParseRTReport(data []byte) (RTReportSnapshot, bool) {
	if !hasEOFSentinel(data) {
		return RTReportSnapshot{
			Available:  false,
			Status:     "unavailable",
			Sampled:    true,
			VHostRates: []RTReqRate{},
			ExtApps:    []RTExtApp{},
		}, false
	}
	snap := RTReportSnapshot{
		Available:   true,
		Status:      "ok",
		Sampled:     true,
		WorkerFiles: 1,
		CollectedAt: time.Now().UTC(),
		VHostRates:  []RTReqRate{},
		ExtApps:     []RTExtApp{},
	}
	vhostAgg := make(map[string]RTReqRate)
	extAgg := make(map[extAppKey]RTExtApp)
	var bestUptimeSecs int64 = -1
	parsed := parseRTReport(data)
	mergeParsedReport(&snap, parsed, vhostAgg, extAgg, &bestUptimeSecs)
	finalizeRTReportAggregates(&snap, vhostAgg, extAgg)
	return snap, true
}

func parseRTReport(data []byte) rtReportParsed {
	var out rtReportParsed
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), int(MaxRTReportBytes))
	for lines := 0; lines < maxRTReportLines && scanner.Scan(); lines++ {
		line := strings.TrimSpace(strings.TrimRight(scanner.Text(), "\r"))
		if line == "" || line == "EOF" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "VERSION:"):
			out.version = strings.TrimSpace(strings.TrimPrefix(line, "VERSION:"))
		case strings.HasPrefix(line, "UPTIME:"):
			out.uptime = strings.TrimSpace(strings.TrimPrefix(line, "UPTIME:"))
		case strings.HasPrefix(line, "BPS_IN:"):
			parseBPSLine(line, &out)
		case strings.HasPrefix(line, "MAXCONN:"):
			parseConnLine(line, &out)
		case strings.HasPrefix(line, "REQ_RATE "):
			parseReqRateLine(line, &out)
		case strings.HasPrefix(line, "EXTAPP "):
			if app, ok := parseExtAppLine(line); ok {
				out.extApps = append(out.extApps, app)
			}
		}
	}
	return out
}

func parseBPSLine(line string, out *rtReportParsed) {
	for _, item := range strings.Split(line, ",") {
		k, v, ok := splitRTField(item)
		if !ok {
			continue
		}
		val, err := parseRTUint(v)
		if err != nil {
			continue
		}
		switch k {
		case "BPS_IN":
			out.bpsIn = val
		case "BPS_OUT":
			out.bpsOut = val
		case "SSL_BPS_IN":
			out.sslBPSIn = val
		case "SSL_BPS_OUT":
			out.sslBPSOut = val
		}
	}
}

func parseConnLine(line string, out *rtReportParsed) {
	for _, item := range strings.Split(line, ",") {
		k, v, ok := splitRTField(item)
		if !ok {
			continue
		}
		val, err := parseRTUint(v)
		if err != nil {
			continue
		}
		switch k {
		case "MAXCONN":
			out.maxConn = val
		case "MAXSSL_CONN":
			out.maxSSLConn = val
		case "PLAINCONN":
			out.plainConn = val
		case "AVAILCONN":
			out.availConn = val
		case "IDLECONN":
			out.idleConn = val
		case "SSLCONN":
			out.sslConn = val
		case "AVAILSSL":
			out.availSSL = val
		}
	}
}

func parseReqRateLine(line string, out *rtReportParsed) {
	rest := strings.TrimPrefix(line, "REQ_RATE ")
	vhost, fields, ok := consumeBracketToken(rest)
	if !ok {
		return
	}
	fields = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(fields), ":"))
	rate := RTReqRate{VHost: vhost}
	for _, item := range strings.Split(fields, ",") {
		k, v, fok := splitRTField(item)
		if !fok {
			continue
		}
		applyReqRateField(&rate, k, v)
	}
	if vhost == "" {
		out.globalRate = rate
		out.hasGlobal = true
		return
	}
	out.vhostRates = append(out.vhostRates, rate)
}

func applyReqRateField(rate *RTReqRate, k, v string) {
	switch k {
	case "REQ_PROCESSING":
		if n, err := parseRTUint(v); err == nil {
			rate.ReqProcessing = n
		}
	case "REQ_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.ReqPerSec = f
		}
	case "TOT_REQS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotReqs = n
		}
	case "PUB_CACHE_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.PubCacheHitsPerSec = f
		}
	case "TOTAL_PUB_CACHE_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalPubCacheHits = n
		}
	case "PRIVATE_CACHE_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.PrivateCacheHitsPerSec = f
		}
	case "TOTAL_PRIVATE_CACHE_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalPrivateCacheHits = n
		}
	case "STATIC_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.StaticHitsPerSec = f
		}
	case "TOTAL_STATIC_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalStaticHits = n
		}
	}
}

func parseExtAppLine(line string) (RTExtApp, bool) {
	rest := strings.TrimPrefix(line, "EXTAPP ")
	typ, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	vhost, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	name, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	fields := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), ":"))
	app := RTExtApp{Type: typ, VHost: vhost, Name: name}
	for _, item := range strings.Split(fields, ",") {
		k, v, fok := splitRTField(item)
		if !fok {
			continue
		}
		applyExtAppField(&app, k, v)
	}
	return app, true
}

func applyExtAppField(app *RTExtApp, k, v string) {
	switch k {
	case "CMAXCONN":
		if n, err := parseRTUint(v); err == nil {
			app.CMaxConn = n
		}
	case "EMAXCONN":
		if n, err := parseRTUint(v); err == nil {
			app.EMaxConn = n
		}
	case "POOL_SIZE":
		if n, err := parseRTUint(v); err == nil {
			app.PoolSize = n
		}
	case "INUSE_CONN":
		if n, err := parseRTUint(v); err == nil {
			app.InUseConn = n
		}
	case "IDLE_CONN":
		if n, err := parseRTUint(v); err == nil {
			app.IdleConn = n
		}
	case "WAITQUE_DEPTH", "WAITQ":
		if n, err := parseRTUint(v); err == nil {
			app.WaitQDepth = n
		}
	case "REQ_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			app.ReqPerSec = f
		}
	case "TOT_REQS":
		if n, err := parseRTUint(v); err == nil {
			app.TotReqs = n
		}
	}
}

func consumeBracketToken(s string) (token, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(s, "[") {
		return "", "", false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[1:closeIdx]), s[closeIdx+1:], true
}

func splitRTField(item string) (key, val string, ok bool) {
	idx := strings.IndexByte(item, ':')
	if idx < 0 {
		return "", "", false
	}
	key = strings.ToUpper(strings.TrimSpace(item[:idx]))
	val = strings.TrimSpace(item[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func parseRTUint(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(s), 10, 64)
}

func parseRTFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxRTFloat {
		return 0, errors.New("invalid float metric")
	}
	return v, nil
}

func mergeParsedReport(snap *RTReportSnapshot, p rtReportParsed, vhostAgg map[string]RTReqRate, extAgg map[extAppKey]RTExtApp, bestUptimeSecs *int64) {
	if snap.Version == "" && p.version != "" {
		snap.Version = p.version
	}
	if p.uptime != "" {
		secs := parseUptimeSecs(p.uptime)
		if snap.Uptime == "" || (secs >= 0 && secs > *bestUptimeSecs) {
			snap.Uptime = p.uptime
			*bestUptimeSecs = secs
		}
	}
	snap.BPSIn += p.bpsIn
	snap.BPSOut += p.bpsOut
	snap.SSLBPSIn += p.sslBPSIn
	snap.SSLBPSOut += p.sslBPSOut
	snap.MaxConn += p.maxConn
	snap.MaxSSLConn += p.maxSSLConn
	snap.PlainConn += p.plainConn
	snap.AvailConn += p.availConn
	snap.IdleConn += p.idleConn
	snap.SSLConn += p.sslConn
	snap.AvailSSL += p.availSSL

	if p.hasGlobal {
		addRTReqRate(&snap.GlobalReqRate, p.globalRate)
	}
	for _, vr := range p.vhostRates {
		cur := vhostAgg[vr.VHost]
		cur.VHost = vr.VHost
		addRTReqRate(&cur, vr)
		vhostAgg[vr.VHost] = cur
	}
	for _, app := range p.extApps {
		key := extAppKey{typ: app.Type, vhost: app.VHost, name: app.Name}
		cur := extAgg[key]
		cur.Type = app.Type
		cur.VHost = app.VHost
		cur.Name = app.Name
		cur.CMaxConn += app.CMaxConn
		cur.EMaxConn += app.EMaxConn
		cur.PoolSize += app.PoolSize
		cur.InUseConn += app.InUseConn
		cur.IdleConn += app.IdleConn
		cur.WaitQDepth += app.WaitQDepth
		cur.ReqPerSec += app.ReqPerSec
		cur.TotReqs += app.TotReqs
		extAgg[key] = cur
	}
}

func addRTReqRate(dst *RTReqRate, src RTReqRate) {
	dst.ReqProcessing += src.ReqProcessing
	dst.ReqPerSec += src.ReqPerSec
	dst.TotReqs += src.TotReqs
	dst.PubCacheHitsPerSec += src.PubCacheHitsPerSec
	dst.TotalPubCacheHits += src.TotalPubCacheHits
	dst.PrivateCacheHitsPerSec += src.PrivateCacheHitsPerSec
	dst.TotalPrivateCacheHits += src.TotalPrivateCacheHits
	dst.StaticHitsPerSec += src.StaticHitsPerSec
	dst.TotalStaticHits += src.TotalStaticHits
}

func finalizeRTReportAggregates(snap *RTReportSnapshot, vhostAgg map[string]RTReqRate, extAgg map[extAppKey]RTExtApp) {
	if len(vhostAgg) > 0 {
		snap.VHostRates = make([]RTReqRate, 0, len(vhostAgg))
		for _, vr := range vhostAgg {
			snap.VHostRates = append(snap.VHostRates, vr)
		}
		sort.Slice(snap.VHostRates, func(i, j int) bool {
			return snap.VHostRates[i].VHost < snap.VHostRates[j].VHost
		})
	}
	if len(extAgg) > 0 {
		snap.ExtApps = make([]RTExtApp, 0, len(extAgg))
		for _, app := range extAgg {
			snap.ExtApps = append(snap.ExtApps, app)
		}
		sort.Slice(snap.ExtApps, func(i, j int) bool {
			if snap.ExtApps[i].VHost != snap.ExtApps[j].VHost {
				return snap.ExtApps[i].VHost < snap.ExtApps[j].VHost
			}
			if snap.ExtApps[i].Type != snap.ExtApps[j].Type {
				return snap.ExtApps[i].Type < snap.ExtApps[j].Type
			}
			return snap.ExtApps[i].Name < snap.ExtApps[j].Name
		})
	}
}

func parseUptimeSecs(raw string) int64 {
	s := strings.TrimSpace(raw)
	var days int64
	if idx := strings.Index(strings.ToLower(s), "day"); idx >= 0 {
		dStr := strings.TrimSpace(s[:idx])
		if d, err := strconv.ParseInt(dStr, 10, 64); err == nil && d >= 0 {
			days = d
		}
		if comma := strings.IndexByte(s[idx:], ','); comma >= 0 {
			s = strings.TrimSpace(s[idx+comma+1:])
		} else {
			return days * 86400
		}
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return -1
	}
	h, errh := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	m, errm := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	sec, errs := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
	if errh != nil || errm != nil || errs != nil || h < 0 || m < 0 || sec < 0 {
		return -1
	}
	return days*86400 + h*3600 + m*60 + sec
}
