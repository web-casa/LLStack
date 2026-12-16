package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/mcp"
	"github.com/web-casa/llstack-panel/internal/store"
)

func ctlMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: llstack ctl mcp <status|enable|disable|snippet|export-skill> [flags]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("mcp-"+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/llstack/llstack.yaml", "panel config yaml path")
	allowWrite := fs.Bool("allow-write", false, "enable two-phase Propose-then-Confirm write tools")
	baseURL := fs.String("url", "http://127.0.0.1:8080", "panel base URL for client snippets")
	outPath := fs.String("out", "llstack-skill.tar.gz", "output path for export-skill")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	switch sub {
	case "export-skill":
		blob, err := mcp.BuildSkillTarGz()
		if err != nil {
			fmt.Fprintf(stderr, "export-skill failed: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*outPath, blob, 0o644); err != nil {
			fmt.Fprintf(stderr, "write %s: %v\n", *outPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "Exported embedded LLStack Agent Skill bundle to %s (%d bytes)\n", *outPath, len(blob))
		return 0

	case "snippet":
		snips := mcp.BuildClientSnippets(*baseURL)
		fmt.Fprintln(stdout, "# Claude Code:")
		fmt.Fprintln(stdout, snips["claude_code"])
		fmt.Fprintln(stdout, "\n# Codex (~/.codex/config.toml):")
		fmt.Fprintln(stdout, snips["codex_toml"])
		fmt.Fprintln(stdout, "# Cursor (mcp.json):")
		fmt.Fprintln(stdout, snips["cursor_json"])
		return 0

	case "status", "enable", "disable":
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "load config %s: %v\n", *cfgPath, err)
			return 1
		}
		st, err := store.Open(cfg.Database.Path)
		if err != nil {
			fmt.Fprintf(stderr, "open sqlite %s: %v\n", cfg.Database.Path, err)
			return 1
		}
		defer st.Close()
		ctx := context.Background()
		if sub == "enable" {
			if err := st.SetSetting(ctx, mcp.SettingEnabledKey, "1"); err != nil {
				fmt.Fprintf(stderr, "enable mcp failed: %v\n", err)
				return 1
			}
			if *allowWrite {
				_ = st.SetSetting(ctx, mcp.SettingAllowWriteKey, "1")
			}
			fmt.Fprintln(stdout, "MCP Streamable HTTP server ENABLED.")
		} else if sub == "disable" {
			_ = st.SetSetting(ctx, mcp.SettingEnabledKey, "0")
			_ = st.SetSetting(ctx, mcp.SettingAllowWriteKey, "0")
			fmt.Fprintln(stdout, "MCP Streamable HTTP server DISABLED.")
		}
		en, _, _ := st.GetSetting(ctx, mcp.SettingEnabledKey)
		wr, _, _ := st.GetSetting(ctx, mcp.SettingAllowWriteKey)
		en = strings.TrimSpace(en)
		wr = strings.TrimSpace(wr)
		if en == "" {
			en = "0"
		}
		if wr == "" {
			wr = "0"
		}
		fmt.Fprintf(stdout, "mcp.enabled=%s mcp.allow_write=%s protocol=%s\n", en, wr, mcp.ProtocolVersion)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown mcp subcommand %q\n", sub)
		return 2
	}
}
