package skills

import "embed"

// FS embeds the official LLStack v2 Agent Skill bundle (skills/llstack/**) directly
// into the static Go binary so /api/v1/mcp/skill.tar.gz and `llstack ctl mcp export-skill`
// work offline with zero external files required.
//
//go:embed llstack
var FS embed.FS
