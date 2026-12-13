"""Generate checked-in harness profiles from the three root Markdown sources."""
import argparse
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLES = {'atlas-reverser': ('atlas_rw', 'Document SSD subsystems using the active Ghidra project.'),
         'atlas-skeptic': ('atlas_ro', 'Review the frozen SSD evidence independently.')}


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2) + '\n'


def markdown(header, body):
    # JSON values are valid YAML scalars, arrays and mappings.
    return '---\n' + ''.join(k + ': ' + json.dumps(v) + '\n' for k, v in header.items()) + '---\n\n' + body


def tool_preferences(local, server, cfg):
    # Codex persists the user's decisions here. Do not lose or copy them to
    # a different executable/profile. A fresh profile gets no approvals.
    old = local.get('mcp_servers', {}).get(server, {})
    if not old or any(old.get(k) != cfg[k] for k in ('command', 'args')):
        return ''
    if set(old) - {'command', 'args', 'startup_timeout_sec', 'tools'}:
        return ''
    out = ''
    for tool, pref in old.get('tools', {}).items():
        if (re.fullmatch(r'[A-Za-z0-9_]+', tool) and set(pref) == {'approval_mode'}
                and isinstance(pref['approval_mode'], str)):
            out += f'\n[mcp_servers.{server}.tools.{tool}]\napproval_mode = {json.dumps(pref["approval_mode"])}\n'
    return out


def generate(native=False, opencode=1):
    output = {}
    skill = (ROOT / 'SKILL.md').read_text(encoding='utf-8')
    for prefix in ('.agents', '.claude'):
        output[f'{prefix}/skills/atlas-re/SKILL.md'] = skill
    output['.opencode/commands/atlas-re.md'] = markdown(
        {'description': 'Document SSD firmware with atlas-re.'},
        'Use the atlas-re skill with $ARGUMENTS. Follow its handoff to NVMe-simulator/atlas-results.\n')
    servers = {}
    for server in ('atlas_rw', 'atlas_ro'):
        flags = ['--state', '.atlas-re/current'] + (['--readonly'] if server == 'atlas_ro' else [])
        argv = (['atlas-re', 'mcp'] if native else
                ['docker', 'compose', 'run', '--rm', '-T', 'bridge', 'python', '-m', 'atlas_re.mcp_bridge'])
        servers[server] = dict(command=argv[0], args=argv[1:] + flags)
    loader = (['atlas-re','mcp','--loader'] if native else
              ['docker','compose','run','--rm','-T','bridge','python','-m','atlas_re.mcp_bridge','--loader-proxy'])
    servers['atlas_loader'] = dict(command=loader[0], args=loader[1:])
    for f in ('.mcp.json', '.agents/mcp_config.json', '.kimi-code/mcp.json'):
        output[f] = dump({'mcpServers': servers})
    mcp = {n: dict(type='local', command=[s['command'], *s['args']]) for n, s in servers.items()}
    output['opencode.json'] = dump({'$schema': 'https://opencode.ai/config.json',
                                    'mcp': mcp if opencode == 1 else {'servers': mcp}})
    local_path = ROOT / '.codex/config.toml'
    local = tomllib.loads(local_path.read_text()) if local_path.is_file() else {}
    tables = [f"[mcp_servers.{name}]\ncommand = {json.dumps(cfg['command'])}\n"
              f"args = {json.dumps(cfg['args'])}\nstartup_timeout_sec = 120\n" + tool_preferences(local, name, cfg) for name, cfg in servers.items()]
    output['.codex/config.toml'] = '[agents]\nmax_depth = 1\n\n' + '\n'.join(tables)
    guard = 'python scripts/role_guard.py' if native else 'docker compose run --rm -T guard'
    output['.codex/hooks.json'] = dump({'hooks': {'PreToolUse': [
        {'matcher': '.*', 'hooks': [{'type': 'command', 'command': guard + ' || exit 2'}]}]}})
    for role, (server, description) in ROLES.items():
        prompt_file = 'PROMPT_' + role.split('-')[1].upper() + '.md'
        prompt = (ROOT / prompt_file).read_text(encoding='utf-8')
        output['atlas_re/resources/' + prompt_file] = prompt
        common = dict(name=role, description=description)
        tools = ['mcp__' + server + '__*']
        output[f'.claude/agents/{role}.md'] = markdown(dict(common, tools=tools), prompt)
        output[f'.kimi-code/agents/{role}.md'] = markdown(dict(common, tools=tools, subagents=[]), prompt)
        # Antigravity expects native tool IDs in tools and inline MCP server records.
        output[f'.agents/agents/{role}.md'] = markdown(dict(common, tools=[], subagent=True, mainAgent=False,
              mcpServers=[dict(name=server, **servers[server])]), prompt)
        if opencode == 1:
            perms = {'permission': {'*': 'deny', server + '_*': 'allow'}}
        else:
            perms = {'permissions': [{'action': '*', 'resource': '*', 'effect': 'deny'},
                                    {'action': server + '_*', 'resource': '*', 'effect': 'allow'}]}
        output[f'.opencode/agents/{role}.md'] = markdown(dict(description=description, mode='subagent', **perms), prompt)
        output[f'.codex/agents/{role}.toml'] = (f'name = "{role}"\ndescription = "{description}"\n'
            + 'developer_instructions = ' + json.dumps(prompt, ensure_ascii=False) + '\n\n'
            + '[features]\nshell_tool = false\napps = false\nplugins = false\nmemories = false\nrequest_permissions_tool = false\n')
    return output


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--check', action='store_true')
    p.add_argument('--native', action='store_true', help='use local atlas-re for all MCP servers')
    p.add_argument('--opencode', type=int, choices=[1, 2], default=1)
    args = p.parse_args()
    drift = []
    for path, content in generate(args.native, args.opencode).items():
        target = ROOT / path
        if not target.is_file() or target.read_text(encoding='utf-8') != content:
            if args.check:
                drift.append(path)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding='utf-8')
    if drift:
        raise SystemExit('Generated files differ: ' + ', '.join(drift))


if __name__ == '__main__':
    main()
