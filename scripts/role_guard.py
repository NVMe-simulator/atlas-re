"""Codex PreToolUse enforcement for the two project roles."""
import json
import sys


def decision(event):
    prefixes = {'atlas-reverser': 'mcp__atlas_rw__', 'atlas-skeptic': 'mcp__atlas_ro__'}
    role = event.get('agent_type')
    tool = event.get('tool_name', '')
    # Code Mode delivers the canonical nested tool name at PreToolUse.
    # A probe calls the opposite server with a nonexistent module. Only this
    # hook produces the role-specific receipt, even before a run is READY.
    args = event.get('tool_input')
    if (not role and not event.get('agent_id') and isinstance(args, dict)
            and args.get('module') == '__atlas_role_probe__'
            and tool in ('mcp__atlas_rw__inventory', 'mcp__atlas_ro__inventory')):
        return deny(f'ATLAS_ROLE_GUARD no subagent identity for {tool}')
    if (role in prefixes and isinstance(args, dict)
            and args.get('module') == '__atlas_role_probe__'
            and tool in ('mcp__atlas_rw__inventory', 'mcp__atlas_ro__inventory')
            and not tool.startswith(prefixes[role])):
        return deny(f'ATLAS_ROLE_GUARD {role} denied {tool}')
    if role in prefixes and tool.startswith(prefixes[role]):
        return {}
    if role not in prefixes and (role or not event.get('agent_id')):
        return {}
    return deny('Tool outside the Atlas role or missing subagent identity.')


def deny(reason):
    return {'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny',
            'permissionDecisionReason': reason}}


if __name__ == '__main__':
    print(json.dumps(decision(json.load(sys.stdin))))
