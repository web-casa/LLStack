package wordpress

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeExtractor struct {
	siteID string
	files  map[string]string
}

func (f *fakeExtractor) ExtractTarStream(_ context.Context, siteID string, r io.Reader) (int, int64, error) {
	f.siteID = siteID
	f.files = map[string]string{}
	tr := tar.NewReader(r)
	var total int64
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, total, err
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				return count, total, err
			}
			f.files[hdr.Name] = string(b)
			total += int64(len(b))
			count++
		}
	}
	return count, total, nil
}

type fakePriv struct {
	ops []string
}

func (p *fakePriv) Call(_ context.Context, op string, _ map[string]any) (map[string]any, error) {
	p.ops = append(p.ops, op)
	return map[string]any{"ok": true}, nil
}

func makeTarGz(t *testing.T, entries []struct {
	name     string
	body     string
	typeflag byte
	mode     int64
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tf,
		}
		if tf == tar.TypeSymlink {
			hdr.Size = 0
			hdr.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstallUsesSandboxedExtractorAndWritesWpConfig(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(context.Background(), store.Site{
		ID: "wpsite1", Name: "wp.example.test", LinuxUser: "www-wpsite1",
		HomeDir: "/nonexistent/readonly/home", Status: "active", AppType: "php",
		FeatureFlags: "{}", Limits: "{}",
	}); err != nil {
		t.Fatal(err)
	}

	tarball := makeTarGz(t, []struct {
		name     string
		body     string
		typeflag byte
		mode     int64
	}{
		{name: "wordpress/index.php", body: "<?php echo 'WP'; ?>"},
		{name: "wordpress/wp-includes/version.php", body: "<?php $wp_version = '6.9';"},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarball)
	}))
	defer srv.Close()

	ex := &fakeExtractor{}
	fp := &fakePriv{}
	svc := NewService(st, nil, fp, "/nonexistent/readonly", nil)
	svc.SetFilesExtractor(ex)
	svc.SetDownloadURL(srv.URL)

	res, err := svc.Install(context.Background(), "wpsite1", InstallRequest{
		Language:    "en",
		TablePrefix: "ll_",
	})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if ex.siteID != "wpsite1" {
		t.Fatalf("expected extractor site wpsite1, got %q", ex.siteID)
	}
	if ex.files["index.php"] != "<?php echo 'WP'; ?>" {
		t.Fatalf("missing index.php in extracted files: %+v", ex.files)
	}
	wpCfg := ex.files["wp-config.php"]
	if !strings.Contains(wpCfg, "define('DB_NAME', 'wpsite1_wp')") || !strings.Contains(wpCfg, "$table_prefix = 'll_'") {
		t.Fatalf("unexpected wp-config.php content:\n%s", wpCfg)
	}
	if res.DBName != "wpsite1_wp" || len(res.DBPassword) != 24 {
		t.Fatalf("unexpected InstallResult: %+v", res)
	}
	if len(fp.ops) != 1 || fp.ops[0] != "site.prepare" {
		t.Fatalf("expected site.prepare finalization, got %v", fp.ops)
	}
}

func TestInstallRejectsTraversalAndSymlinkArchives(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	_ = st.InsertSite(context.Background(), store.Site{
		ID: "wpsite2", Name: "wp2.example.test", LinuxUser: "www-wpsite2",
		HomeDir: "/tmp/h", Status: "active", AppType: "php", FeatureFlags: "{}", Limits: "{}",
	})

	for _, tc := range []struct {
		name string
		blob []byte
	}{
		{
			"traversal",
			makeTarGz(t, []struct {
				name     string
				body     string
				typeflag byte
				mode     int64
			}{{name: "wordpress/a/../../etc/evil", body: "x"}}),
		},
		{
			"symlink",
			makeTarGz(t, []struct {
				name     string
				body     string
				typeflag byte
				mode     int64
			}{{name: "wordpress/evil-link", typeflag: tar.TypeSymlink}}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(tc.blob)
			}))
			defer srv.Close()
			ex := &fakeExtractor{}
			svc := NewService(st, nil, &fakePriv{}, "/tmp", nil)
			svc.SetFilesExtractor(ex)
			svc.SetDownloadURL(srv.URL)
			if _, err := svc.Install(context.Background(), "wpsite2", InstallRequest{}); err == nil {
				t.Fatalf("case %s: expected error, got nil", tc.name)
			}
			if len(ex.files) != 0 {
				t.Fatalf("case %s: extractor should not have been invoked", tc.name)
			}
		})
	}
}
