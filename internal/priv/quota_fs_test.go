package priv

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseMountInfoForQuotaXFSAndExt4(t *testing.T) {
	sample := `
22 1 253:0 / / rw,relatime shared:1 - xfs /dev/mapper/rl-root rw,seclabel,attr2,inode64,logbufs=8,logbsize=32k,noquota
35 22 253:1 / /srv/llstack rw,relatime shared:2 - xfs /dev/mapper/rl-srv rw,seclabel,attr2,inode64,uquota,prjquota
42 22 8:16 / /mnt/ext4-enabled rw,relatime - ext4 /dev/sdb1 rw,usrquota
43 22 8:17 / /mnt/ext4-disabled rw,relatime - ext4 /dev/sdb2 rw,data=ordered
`
	// Root XFS with noquota -> disabled with actionable guidance.
	rootInfo := parseMountInfoForQuota(sample, "/")
	if rootInfo.FSType != "xfs" || rootInfo.Backend != "xfs_quota" || rootInfo.Available {
		t.Fatalf("unexpected root XFS info: %+v", rootInfo)
	}
	if !strings.Contains(rootInfo.Guidance, "uquota") {
		t.Fatalf("missing uquota guidance: %+v", rootInfo)
	}

	// /srv/llstack/sites on XFS with uquota -> enabled!
	srvInfo := parseMountInfoForQuota(sample, "/srv/llstack/sites")
	if !srvInfo.Available || srvInfo.Backend != "xfs_quota" || srvInfo.MountPoint != "/srv/llstack" {
		t.Fatalf("unexpected srv XFS info: %+v", srvInfo)
	}

	// ext4 enabled vs disabled
	extOn := parseMountInfoForQuota(sample, "/mnt/ext4-enabled/sites")
	if !extOn.Available || extOn.Backend != "setquota" {
		t.Fatalf("unexpected ext4 enabled info: %+v", extOn)
	}
	extOff := parseMountInfoForQuota(sample, "/mnt/ext4-disabled/sites")
	if extOff.Available || extOff.Backend != "setquota" || !strings.Contains(extOff.Guidance, "usrquota") {
		t.Fatalf("unexpected ext4 disabled info: %+v", extOff)
	}
}

func TestParseXFSQuotaOutputAndPlan(t *testing.T) {
	blockSample := `/dev/mapper/rl-srv       102400    5242880    5242880     00 [--------]`
	inodeSample := `/dev/mapper/rl-srv         1200     200000     200000     00 [--------]`
	hb, ub, hi, ui, err := parseXFSQuotaOutput(blockSample, inodeSample)
	if err != nil {
		t.Fatalf("parseXFSQuotaOutput: %v", err)
	}
	if hb != 5242880 || ub != 102400 || hi != 200000 || ui != 1200 {
		t.Fatalf("parsed mismatch: hb=%d ub=%d hi=%d ui=%d", hb, ub, hi, ui)
	}
	// Missing inode output must fail explicitly rather than silently returning 0.
	if _, _, _, _, err := parseXFSQuotaOutput(blockSample, ""); err == nil {
		t.Fatal("expected error on missing inode output")
	}

	cfg := testCfg()
	cfg.quotaFSType = "xfs"
	cfg.quotaFS = "/srv/llstack"
	fn := newRegistry(cfg)["quota.set"]
	raw, _ := json.Marshal(map[string]any{"user": "www-site001", "disk_mb": 2048, "inodes": 100000})
	p, data, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("xfs quota.set: %v", err)
	}
	assertPlanBins(t, p)
	ex := p.actions[0].exec
	if ex.bin != binPaths["xfs_quota"] {
		t.Fatalf("expected xfs_quota, got %s", ex.bin)
	}
	wantCmd := "limit -u bsoft=2048m bhard=2048m isoft=100000 ihard=100000 www-site001"
	if len(ex.args) != 4 || ex.args[2] != wantCmd || ex.args[3] != "/srv/llstack" {
		t.Fatalf("unexpected xfs_quota args: %v", ex.args)
	}
	if !ex.failOnOutput {
		t.Fatal("expected failOnOutput=true for xfs_quota to catch silent exit-0 errors")
	}
	if data.(map[string]any)["backend"] != "xfs_quota" {
		t.Fatalf("unexpected data: %v", data)
	}
}
