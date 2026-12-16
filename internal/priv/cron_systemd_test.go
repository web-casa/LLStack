package priv

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCronToSystemdCalendar(t *testing.T) {
	cases := []struct {
		cron string
		want string
	}{
		{"* * * * *", "*-*-* *:*:00"},
		{"*/5 * * * *", "*-*-* *:00/5:00"},
		{"30 2 * * 1-5", "Mon..Fri *-*-* 02:30:00"},
		{"0 0 1 * *", "*-*-01 00:00:00"},
		{"15,45 8-18/2 * 1,6 0,6", "Sun,Sat *-01,06-* 08..18/2:15,45:00"},
	}
	for _, tc := range cases {
		got, err := CronToSystemdCalendar(tc.cron)
		if err != nil {
			t.Errorf("CronToSystemdCalendar(%q) err=%v", tc.cron, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CronToSystemdCalendar(%q) = %q, want %q", tc.cron, got, tc.want)
		}
	}
	for _, bad := range []string{
		"* * *", "60 * * * *", "* 25 * * *", "* * 0 * *", "*/0 * * * *", "* * * * 9",
		"0 0 1 * 1",     // DOM + DOW ambiguous (POSIX OR vs systemd AND)
		"*,5 * * * *",   // wildcard inside comma list
		"0 0 * * */2",   // step in DOW unsupported
	} {
		if _, err := CronToSystemdCalendar(bad); err == nil {
			t.Errorf("expected invalid cron %q to be rejected", bad)
		}
	}
}

func TestCronTimerApplyUsesSiteSliceAndHardening(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["cron.timer_apply"]
	raw, _ := json.Marshal(map[string]any{
		"site":     "site001",
		"job_id":   7,
		"schedule": "*/10 * * * *",
		"command":  "/usr/bin/php wp-cron.php",
		"enabled":  true,
	})
	p, data, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("cron.timer_apply: %v", err)
	}
	assertPlanBins(t, p)
	var svcContent, timerContent string
	for _, a := range p.actions {
		if a.kind == actWrite {
			if strings.HasSuffix(a.write.path, ".service") {
				svcContent = a.write.content
			}
			if strings.HasSuffix(a.write.path, ".timer") {
				timerContent = a.write.content
			}
		}
	}
	for _, want := range []string{
		"User=www-site001",
		"Group=www-site001",
		"Slice=llstack-site-site001.slice",
		"NoNewPrivileges=yes",
		"PrivateTmp=yes",
		"ProtectSystem=strict",
	} {
		if !strings.Contains(svcContent, want) {
			t.Errorf("service unit missing %q:\n%s", want, svcContent)
		}
	}
	if !strings.Contains(timerContent, "OnCalendar=*-*-* *:00/10:00") {
		t.Errorf("timer unit missing OnCalendar:\n%s", timerContent)
	}
	m := data.(map[string]any)
	if m["slice"] != "llstack-site-site001.slice" {
		t.Fatalf("unexpected metadata: %+v", m)
	}
}
