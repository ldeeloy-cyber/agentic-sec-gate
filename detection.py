"""Scope-aware Python heuristics and structured MCP configuration checks.

This is a bounded, conservative static analysis, not a proof of runtime safety.
"""
import ast
import json
import re

from gate_core import GateError

SOURCES = {"user_input", "user_message", "user_query", "request", "request_data",
           "event_payload", "payload", "body", "query", "message", "text",
           "retrieved_context", "tool_output", "model_output"}
SINKS = {"system_prompt", "system_message", "instructions"}
TOOL_SINKS = {"ShellTool", "BashProcess", "PythonREPLTool"}
PIN = re.compile(r"@\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


def name_of(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def python_findings(content, filename):
    try:
        tree = ast.parse(content, filename=filename)
    except SyntaxError as exc:
        raise GateError(f"Python parsing failed: {filename}") from exc
    found = set()
    functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    def emit(rule, node):
        found.add((rule, node.lineno))

    def tainted(node, env, depth=0):
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return env.get(node.id, node.id.lower() in SOURCES)
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Call):
            fn = name_of(node.func)
            if fn in {"input", "getenv"}:
                return True
            if isinstance(node.func, ast.Name) and fn in functions and depth < 3:
                function = functions[fn]
                local = dict(env)
                for param, arg in zip(function.args.args, node.args):
                    local[param.arg] = tainted(arg, env, depth+1)
                for kw in node.keywords:
                    if kw.arg:
                        local[kw.arg] = tainted(kw.value, env, depth+1)
                # Summarize direct return expressions; other bodies remain conservative.
                if len(function.body) == 1 and isinstance(function.body[0], ast.Return):
                    return tainted(function.body[0].value, local, depth+1)
        return any(tainted(child, env, depth) for child in ast.iter_child_nodes(node))

    def inspect_expr(node, env):
        if node is None:
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, ast.Call):
            if name_of(node.func) in TOOL_SINKS:
                emit("AI-AGT-002", node)
            for kw in node.keywords:
                if kw.arg in SINKS and tainted(kw.value, env):
                    emit("AI-PRM-003", kw.value)
        if isinstance(node, ast.Dict):
            pairs = {k.value: v for k, v in zip(node.keys, node.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)}
            for key in SINKS & pairs.keys():
                if tainted(pairs[key], env):
                    emit("AI-PRM-003", pairs[key])
            role = pairs.get("role")
            if (isinstance(role, ast.Constant) and role.value in {"system", "developer"}
                    and "content" in pairs and tainted(pairs["content"], env)):
                emit("AI-PRM-003", pairs["content"])
        for child in ast.iter_child_nodes(node):
            inspect_expr(child, env)

    def assign(target, value, env, line):
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                assign(item, value, env, line)
            return
        name = name_of(target)
        if name.lower() in SINKS and value:
            emit("AI-PRM-003", line)
        if isinstance(target, ast.Name):
            env[name] = value

    def join(*envs):
        names = set().union(*(set(e) for e in envs))
        return {n: any(e.get(n, n.lower() in SOURCES) for e in envs) for n in names}

    def body(stmts, initial):
        env = dict(initial)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local = dict(env)
                for arg in stmt.args.posonlyargs + stmt.args.args + stmt.args.kwonlyargs:
                    local[arg.arg] = arg.arg.lower() in SOURCES
                body(stmt.body, local)
            elif isinstance(stmt, ast.ClassDef):
                body(stmt.body, env)
            elif isinstance(stmt, ast.If):
                inspect_expr(stmt.test, env)
                env = join(body(stmt.body, env), body(stmt.orelse, env))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                local = dict(env)
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    inspect_expr(stmt.iter, env)
                    assign(stmt.target, tainted(stmt.iter, env), local, stmt)
                else:
                    inspect_expr(stmt.test, env)
                for _ in range(3):
                    local = join(env, body(stmt.body, local))
                env = join(local, body(stmt.orelse, local))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    inspect_expr(item.context_expr, env)
                    if item.optional_vars:
                        assign(item.optional_vars, tainted(item.context_expr, env), env, stmt)
                env = body(stmt.body, env)
            elif isinstance(stmt, ast.Try):
                normal = body(stmt.orelse, body(stmt.body, env))
                env = join(normal, *(body(h.body, join(env, normal)) for h in stmt.handlers))
                env = body(stmt.finalbody, env)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = tainted(stmt.value, env)
                inspect_expr(stmt.value, env)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    assign(target, value or (isinstance(stmt, ast.AugAssign) and tainted(target, env)), env, stmt)
            else:
                inspect_expr(stmt, env)
        return env

    body(tree.body, {})
    return sorted(found, key=lambda x: (x[1], x[0]))


def unpinned_runner(command, args):
    runner = command.rsplit("/", 1)[-1]
    if runner not in {"npx", "uvx"}:
        return False
    packages = []
    skip = False
    for arg in args:
        if skip:
            skip = False
            packages.append(arg)
        elif arg in {"--from", "--package", "-p"}:
            skip = True
        elif arg.startswith(("--from=", "--package=")):
            packages.append(arg.split("=", 1)[1])
        elif not arg.startswith("-"):
            packages.append(arg)
            break
    if not packages:
        return True
    package = packages[0]
    if runner == "uvx":
        return not bool(re.search(r"==\d+(?:\.\d+)+(?:[a-zA-Z0-9.-]+)?$", package))
    return not bool(PIN.search(package))


def manifest_findings(content, suffix):
    """Parse configuration, never invoke declared tools or resolve URLs."""
    import yaml
    try:
        data = json.loads(content) if suffix == ".json" else yaml.safe_load(content)
    except (ValueError, yaml.YAMLError, RecursionError) as exc:
        raise GateError("Invalid JSON/YAML manifest") from exc
    found = set()
    seen = set()
    def walk(value, depth=0):
        if depth > 40 or len(seen) > 10000:
            raise GateError("Manifest exceeds analysis complexity limit")
        if not isinstance(value, (dict, list)) or id(value) in seen:
            return
        seen.add(id(value))
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"mcpServers", "mcp_servers"} and isinstance(item, dict):
                    for server in item.values():
                        if not isinstance(server, dict):
                            continue
                        url = server.get("url")
                        if isinstance(url, str) and url.lower().startswith("http://"):
                            found.add("AI-MCP-004")
                        cmd = server.get("command")
                        args = server.get("args", [])
                        if isinstance(cmd, str) and isinstance(args, list) and all(isinstance(a, str) for a in args):
                            if unpinned_runner(cmd, args):
                                found.add("AI-MCP-005")
                        if server.get("host") == "0.0.0.0" or server.get("bind") == "0.0.0.0":
                            found.add("AI-MCP-005")
                walk(item, depth+1)
        else:
            for item in value:
                walk(item, depth+1)
    walk(data)
    return sorted(found)
