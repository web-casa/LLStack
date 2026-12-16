package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	litehttpdConfConvBin = "/usr/bin/litehttpd-confconv"
	confConvMaxInput     = 512 << 10 // 512 KiB
	confConvMaxOutput    = 512 << 10
	confConvMaxVhosts    = 64
)

var (
	reConfConvPortMap = regexp.MustCompile(`^[0-9]{1,5}:[0-9]{1,5}(,[0-9]{1,5}:[0-9]{1,5})*$`)
	reApacheInclude   = regexp.MustCompile(`(?im)^\s*(?:Include(?:Optional)?|ResourceConfig|AccessConfig)\s+`)
)

type litehttpdConfConvArgs struct {
	ApacheConf string `json:"apache_conf"`
	PortMap    string `json:"portmap,omitempty"`
}

func validateLitehttpdConfConv(raw json.RawMessage) (litehttpdConfConvArgs, error) {
	var a litehttpdConfConvArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.confconv: %w", err)
	}
	if strings.TrimSpace(a.ApacheConf) == "" {
		return a, errors.New("litehttpd.confconv: apache_conf is required")
	}
	if len(a.ApacheConf) > confConvMaxInput {
		return a, fmt.Errorf("litehttpd.confconv: apache_conf exceeds %d bytes", confConvMaxInput)
	}
	if strings.ContainsRune(a.ApacheConf, 0) {
		return a, errors.New("litehttpd.confconv: apache_conf contains NUL byte")
	}
	// Block Include/IncludeOptional directives to prevent local file read disclosure via converter.
	if reApacheInclude.MatchString(a.ApacheConf) {
		return a, errors.New("litehttpd.confconv: Include / IncludeOptional directives are disallowed; paste self-contained Apache VirtualHost config instead")
	}
	a.PortMap = strings.TrimSpace(a.PortMap)
	if a.PortMap != "" {
		if !reConfConvPortMap.MatchString(a.PortMap) {
			return a, errors.New("litehttpd.confconv: invalid portmap format (expected e.g. 80:8080,443:8443)")
		}
		for _, pair := range strings.Split(a.PortMap, ",") {
			parts := strings.Split(pair, ":")
			p1, err1 := strconv.Atoi(parts[0])
			p2, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 {
				return a, fmt.Errorf("litehttpd.confconv: port out of range (1..65535) in %q", pair)
			}
		}
	}
	return a, nil
}
