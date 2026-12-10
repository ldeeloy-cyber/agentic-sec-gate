"""Scope-aware Python heuristics and structured MCP configuration checks.

This is a bounded, conservative static analysis, not a proof of runtime safety.
"""
import ast
import json
import re

MAX_AST_NODES = 50000
MAX_ANALYSIS_STEPS = 200000

from gate_core import GateError

SOURCES = {"user_input", "user_message", "user_query", "request", "request_data",
           "event_payload", "payload", "body", "query", "message", "text",
           "retrieved_context", "tool_output", "model_output", "llm_output", "completion"}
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
    if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
        raise GateError("Python AST exceeds analysis complexity limit")
    found = set()
    steps = 0

    def tick():
        nonlocal steps
        steps += 1
        if steps > MAX_ANALYSIS_STEPS:
            raise GateError("Python dataflow exceeds analysis complexity limit")

    functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    aliases = {}
    for item in tree.body:
        if isinstance(item, ast.ImportFrom) and item.module and item.level == 0:
            for alias in item.names:
                aliases[alias.asname or alias.name] = item.module + "." + alias.name
        elif isinstance(item, ast.Import):
            for alias in item.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]

    def qualified(node):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return qualified(node.value) + "." + node.attr
        return ""

    def emit(rule, node):
        found.add((rule, node.lineno))

    def tainted(node, env, depth=0):
        tick()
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
        tick()
        if node is None:
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, ast.Call):
            if name_of(node.func) in TOOL_SINKS:
                emit("AI-AGT-002", node)
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                if node.args and tainted(node.args[0], env):
                    emit("AI-OUT-007", node)
            if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess" and node.func.attr in {"run", "Popen", "call", "check_output"}):
                shell = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True for kw in node.keywords)
                if shell and node.args and tainted(node.args[0], env):
                    emit("AI-OUT-007", node)
            target = qualified(node.func)
            framework_sinks = set()
            if target.startswith("google.adk.") and target.endswith(".Agent"):
                framework_sinks.add("instruction")
            if target.startswith("crewai.") and target.endswith(".Agent"):
                framework_sinks.update({"backstory", "goal", "role"})
            if target.startswith("langgraph.") and target.endswith(".create_react_agent"):
                framework_sinks.update({"prompt", "state_modifier"})
            if target.startswith(("langchain.", "langchain_core.")) and target.endswith(".SystemMessage"):
                framework_sinks.add("content")
                if node.args and tainted(node.args[0], env):
                    emit("AI-PRM-003", node.args[0])
            for kw in node.keywords:
                if kw.arg in SINKS | framework_sinks and tainted(kw.value, env):
                    emit("AI-PRM-003", kw.value)
        if isinstance(node, (ast.List, ast.Tuple)) and node.elts and all(
                isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.elts):
            command, *args = [v.value for v in node.elts]
            if unpinned_runner(command, args):
                emit("AI-MCP-005", node)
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
            tick()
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
    explicit = []
    positional = None
    i = 0
    options = {"--from", "--package", "-p", "--with"}
    while i < len(args):
        arg = args[i]
        if arg in options:
            if i + 1 >= len(args):
                return True
            explicit.append(args[i + 1])
            i += 2
            continue
        if any(arg.startswith(option + "=") for option in options):
            explicit.append(arg.split("=", 1)[1])
        elif arg in {"-y", "--yes", "--quiet", "-q", "--no-cache"}:
            pass
        elif arg == "--":
            positional = args[i + 1] if i + 1 < len(args) else None
            break
        elif arg.startswith("-"):
            return True
        else:
            positional = arg
            break
        i += 1
    packages = explicit or ([positional] if positional else [])
    if not packages:
        return True
    if runner == "uvx":
        return not all(re.search(r"==\d+(?:\.\d+)+(?:[a-zA-Z0-9.-]+)?$", p) for p in packages)
    return not all(PIN.search(p) for p in packages)


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GateError("Duplicate JSON key in scanned manifest")
        result[key] = value
    return result


def _unique_yaml(content):
    import yaml

    class UniqueLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        loader.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                duplicate = key in result
            except TypeError as exc:
                raise GateError("Unsupported YAML mapping key") from exc
            if duplicate:
                raise GateError("Duplicate YAML key in scanned manifest")
            result[key] = loader.construct_object(value_node, deep=deep)
        return result

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return yaml.load(content, Loader=UniqueLoader)


def manifest_findings(content, suffix):
    """Parse configuration, never invoke declared tools or resolve URLs."""
    import yaml
    try:
        data = json.loads(content, object_pairs_hook=_unique_json,
                          parse_constant=lambda _: (_ for _ in ()).throw(GateError("Invalid JSON number"))) if suffix == ".json" else _unique_yaml(content)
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
                if isinstance(key, str) and key.lower() in {"qdrant", "weaviate", "chroma", "pinecone", "pgvector", "vector_store", "vector_db"} and isinstance(item, dict):
                    endpoints = [item.get("url"), item.get("endpoint"), item.get("host")]
                    if any(isinstance(ep, str) and ep.lower().startswith("http://") for ep in endpoints):
                        found.add("AI-RAG-006")
                    if item.get("allow_anonymous") is True or item.get("auth_enabled") is False or ("auth" in item and item["auth"] is None):
                        found.add("AI-RAG-006")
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
