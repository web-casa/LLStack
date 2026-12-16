package ols

import (
	"strings"
	"testing"
)

const (
	testSitesRoot = "/srv/aurapanel/sites"
	testCertsRoot = "/srv/aurapanel/state/certs"
)

func TestRenderContainsCore(t *testing.T) {
	v := validVhost()
	artifacts, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(artifacts) != 2 || artifacts[0].RelPath != "main.conf" || artifacts[1].RelPath != "vhconf.conf" {
		t.Fatalf("main.conf ve vhconf.conf bekleniyordu: %+v", artifacts)
	}
	c := string(artifacts[1].Content)

	checks := []string{
		"docRoot                   /srv/aurapanel/sites/site001/home/",
		"vhDomain                  example.com",
		"vhAliases                 www.example.com",
		"add                     lsapi:lsphp83_site001 php",
		"address                 uds://run/llstack/lsphp/site001/lsphp.sock",
		"autoStart               0",
		"allowOverride           31",
		"indexFiles              index.php, index.html",
		"errorlog /srv/aurapanel/sites/site001/logs/error.log",
	}
	for _, want := range checks {
		if !strings.Contains(c, want) {
			t.Errorf("çıktıda bulunamadı: %q", want)
		}
	}
	// SSL kapalıyken vhssl bloğu OLMAMALI.
	if strings.Contains(c, "vhssl") {
		t.Error("SSL kapalıyken vhssl bloğu üretildi")
	}
	if strings.Contains(c, "RewriteRule ^(.*)$ https://") {
		t.Error("TLSRedirect kapalıyken HTTPS yönlendirme kuralı üretildi")
	}
	if strings.Contains(c, "mod_security") {
		t.Error("WAF kapalıyken mod_security bloğu üretildi")
	}
}

func TestRenderSSLAndFlags(t *testing.T) {
	v := validVhost()
	v.SSL = &SSLConfig{
		CertPath: testCertsRoot + "/example.com/fullchain.pem",
		KeyPath:  testCertsRoot + "/example.com/privkey.pem",
	}
	v.TLSRedirect = true
	v.WAF = true
	artifacts, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	c := string(artifacts[1].Content)
	for _, want := range []string{"vhssl", "keyFile", "certFile", "RewriteRule ^(.*)$ https://", "mod_security"} {
		if !strings.Contains(c, want) {
			t.Errorf("çıktıda bulunamadı: %q", want)
		}
	}
}

// Çıktı deterministik olmalı: aynı girdi → aynı çıktı (drift karşılaştırması).
func TestRenderDeterministic(t *testing.T) {
	v := validVhost()
	a1, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatal(err)
	}
	if string(a1[0].Content) != string(a2[0].Content) {
		t.Fatal("render deterministik değil")
	}
}

// PHP sürümüne göre lsapi handler adı değişmeli ve systemd socket kullanmalı.
func TestRenderPHPVersionSwitch(t *testing.T) {
	for ver, wantHandler := range map[string]string{
		"8.0": "add                     lsapi:lsphp80_site001 php",
		"8.2": "add                     lsapi:lsphp82_site001 php",
		"8.3": "add                     lsapi:lsphp83_site001 php",
		"8.4": "add                     lsapi:lsphp84_site001 php",
		"8.5": "add                     lsapi:lsphp85_site001 php",
	} {
		v := validVhost()
		v.PHPVersion = ver
		a, err := RenderVhost(testSitesRoot, testCertsRoot, v)
		if err != nil {
			t.Fatal(err)
		}
		out := string(a[1].Content)
		if !strings.Contains(out, wantHandler) {
			t.Errorf("%s için handler bulunamadı: %s", ver, wantHandler)
		}
		if !strings.Contains(out, "uds://run/llstack/lsphp/site001/lsphp.sock") {
			t.Errorf("%s için systemd lsphp soketi bulunamadı", ver)
		}
	}
}
