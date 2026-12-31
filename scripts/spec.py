"""Compact outline of an endpoint in the SFOS OpenAPI specification.

Reading the 9 MB firewall_config_openapi.yaml directly is slow and costly;
this resolves $refs and prints one line per field with its type, enum,
limits, default and flags (required / readOnly / writeOnly).

  python -I scripts/spec.py paths [filter]            # collections, e.g. "web"
  python -I scripts/spec.py web/policies              # POST body (default)
  python -I scripts/spec.py web/policies patch        # PATCH body
  python -I scripts/spec.py web/policies get          # GET {idOrName} response
  python -I scripts/spec.py web/policies list         # GET collection response
  python -I scripts/spec.py web/policies post --desc  # include descriptions

The parsed spec is cached in .cache/openapi.json (gitignored).
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "firewall_config_openapi.yaml")
CACHE = os.path.join(ROOT, ".cache", "openapi.json")


def load():
    if os.path.exists(CACHE) and os.path.getmtime(CACHE) >= os.path.getmtime(SPEC):
        with open(CACHE, encoding="utf-8") as f:
            return json.load(f)
    import yaml  # pip install pyyaml

    with open(SPEC, encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(spec, f, default=str)
    return spec


def resolve(spec, node):
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 50:
        node = spec["components"]["schemas"][node["$ref"].split("/")[-1]]
        seen += 1
    return node


def is_ref(spec, node):
    """The API's "reference by ID or name" union (sfos.NameRef in Go)."""
    subs = [resolve(spec, x) for x in node.get("oneOf", [])]
    keys = sorted(tuple(sorted((x.get("properties") or {}).keys())) for x in subs)
    return keys == [("id",), ("name",)]


def flags(node, required):
    out = []
    if required:
        out.append("required")
    for k in ("readOnly", "writeOnly", "nullable", "deprecated"):
        if node.get(k):
            out.append(k)
    for k in ("enum",):
        if k in node:
            out.append("enum=" + "|".join(map(str, node[k])))
    for k in ("default", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems", "pattern", "format"):
        if k in node:
            out.append(f"{k}={node[k]}")
    return out


def walk(spec, node, name, indent, required, desc, depth, seen):
    node = resolve(spec, node)
    if not isinstance(node, dict):
        return
    pad = "  " * indent
    # A single-entry allOf only adds a description: inline it.
    if len(node.get("allOf", [])) == 1 and "properties" not in node:
        merged = dict(resolve(spec, node["allOf"][0]))
        merged.update({k: v for k, v in node.items() if k != "allOf"})
        node = merged
    if is_ref(spec, node):
        print(f"{pad}{name}: ref {{id|name}}  {' '.join(flags(node, required))}".rstrip())
        return
    typ = node.get("type", "")
    for variant in ("oneOf", "anyOf", "allOf"):
        if variant in node:
            print(f"{pad}{name}: {variant} {' '.join(flags(node, required))}".rstrip())
            for i, sub in enumerate(node[variant]):
                sub = resolve(spec, sub)
                title = sub.get("title") or sub.get("description", "")[:40] or f"#{i}"
                walk(spec, sub, f"[{variant} {i}: {title}]", indent + 1, False, desc, depth, seen)
            return
    line = f"{pad}{name}: {typ}"
    if typ == "array":
        items = resolve(spec, node.get("items", {}))
        line = f"{pad}{name}: array of {items.get('type', 'object')}"
    extra = " ".join(flags(node, required))
    if extra:
        line += "  (" + extra + ")"
    if desc and node.get("description"):
        line += "  # " + " ".join(node["description"].split())[:160]
    print(line)
    if depth <= 0:
        return
    if typ == "array":
        node = resolve(spec, node.get("items", {}))
        if any(v in node for v in ("oneOf", "anyOf", "allOf")):
            walk(spec, node, "[]", indent + 1, False, desc, depth - 1, seen)
            return
    req = set(node.get("required", []))
    for k, v in (node.get("properties") or {}).items():
        walk(spec, v, k, indent + 1, k in req, desc, depth - 1, seen)


def body(op):
    if "requestBody" in op:
        return op["requestBody"]["content"].popitem()[1]["schema"]
    for code in ("200", "201"):
        if code in op.get("responses", {}):
            return op["responses"][code]["content"].popitem()[1]["schema"]
    return {}


def normalize(spec, arg):
    """Accept "web/policies" or "/web/policies"; undo Git Bash's rewriting of
    "/web/policies" into "C:/Program Files/Git/web/policies"."""
    arg = arg.replace("\\", "/").rstrip("/")
    if ":" in arg:
        arg = "/" + arg.split("/Git/", 1)[-1] if "/Git/" in arg else arg
    arg = "/" + arg.lstrip("/")
    if arg not in spec["paths"]:
        hits = [p for p in spec["paths"] if p.endswith(arg)]
        if len(hits) == 1:
            return hits[0]
    return arg


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    spec = load()
    desc = "--desc" in argv
    argv = [a for a in argv if a != "--desc"]
    if argv[1] == "paths":
        flt = argv[2] if len(argv) > 2 else ""
        for p, ops in spec["paths"].items():
            if flt in p:
                print(f"{p}  [{' '.join(m.upper() for m in ops if m in ('get', 'post', 'patch', 'put', 'delete'))}]")
        return 0
    path = normalize(spec, argv[1])
    kind = argv[2] if len(argv) > 2 else "post"
    if kind in ("get", "patch", "delete"):
        item = next((p for p in spec["paths"] if p.startswith(path + "/{")), None)
        if not item:
            print(f"no item path under {path}")
            return 1
        op = spec["paths"][item][kind]
        print(f"# {kind.upper()} {item}")
    else:
        op = spec["paths"][path]["get" if kind == "list" else "post"]
        print(f"# {'GET' if kind == 'list' else 'POST'} {path}")
    if op.get("description") and desc:
        print("# " + " ".join(op["description"].split())[:400])
    walk(spec, body(op), "body", 0, False, desc, 12, set())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
