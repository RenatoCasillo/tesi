"""Render the attack graph as a standalone interactive HTML page.

Reads output/full_graph_data.json and output/paths.json. The page chrome (path
panel, stage labels, CSS) lives in templates/.
"""

from __future__ import annotations

import json
import math
import re
import textwrap
from pathlib import Path

from pyvis.network import Network

PROJECT_ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = PROJECT_ROOT / "output"
JSON_PATH = OUTPUT_DIR / "full_graph_data.json"
PATHS_JSON_PATH = OUTPUT_DIR / "paths.json"
HTML_PATH = OUTPUT_DIR / "attack_graph_full_interactive.html"
TEMPLATE_DIR = PROJECT_ROOT / "templates"

# Node colors and shapes per kind; admission checks are amber.
KIND_STYLE = {
    "entry": {"color": "#A91BCCB5", "border": "#6B09BB", "shape": "triangle"},
    "state": {"color": "#2563EB", "border": "#1D4ED8", "shape": "box"},
    "fail":  {"color": "#DC2626", "border": "#991B1B", "shape": "diamond"},
    "check": {"color": "#B45309", "border": "#F59E0B", "shape": "diamond"},
    "goal":  {"color": "#16A34A", "border": "#14532D", "shape": "box"},
}

NODE_SIZE = {"goal": 40, "entry": 35, "fail": 22}
DEFAULT_NODE_SIZE = 28


STAGE_LABELS = {
    0: "Stage 0: Initial Access",
    1: "Stage 1: Privilege and Kernel Access",
    2: "Stage 2: Kernel Capabilities and Controls",
    3: "Stage 3: Consolidation",
    4: "Stage 4: Objectives",
}

# Fixed positions, no physics.
VIS_OPTIONS = """
var options = {
  "nodes": {
    "shape": "box",
    "margin": 14,
    "font": {
      "size": 22,
      "face": "Segoe UI, Tahoma, sans-serif",
      "color": "#ffffff",
      "bold": true
    }
  },
  "layout": {
    "hierarchical": {
      "enabled": false
    }
  },
  "physics": {
    "enabled": false
  },
  "edges": {
    "arrows": {"to": {"enabled": true, "scaleFactor": 0.7}},
    "font": {"size": 0, "color": "#9ca3af", "strokeWidth": 0},
    "smooth": {
      "type": "cubicBezier",
      "forceDirection": "vertical",
      "roundness": 0.32
    }
  },
  "interaction": {
    "hover": true,
    "tooltipDelay": 120,
    "zoomView": true,
    "dragView": true,
    "navigationButtons": true,
    "keyboard": {"enabled": true, "bindToWindow": false}
  }
}
"""


def load_data(path: Path) -> dict:
    """Load graph data from JSON."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_paths(path: Path) -> list[dict]:
    """Load paths for highlighting; return an empty list if absent."""
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def stage_of(attrs: dict) -> int:
    return int(float(attrs.get("stage", 0)))


def stage_positions(data: dict) -> dict[str, tuple[int, int]]:
    """Lay nodes out top-down by stage, wrapping crowded stages onto several rows."""
    nodes_by_stage: dict[int, list[str]] = {}
    for node_id, attrs in data["nodes"].items():
        nodes_by_stage.setdefault(stage_of(attrs), []).append(node_id)

    max_columns, column_gap, row_gap, stage_gap = 10, 300, 125, 170
    positions: dict[str, tuple[int, int]] = {}
    current_y = 0

    for stage in sorted(nodes_by_stage):
        stage_nodes = nodes_by_stage[stage]
        for index, node_id in enumerate(stage_nodes):
            row, column = divmod(index, max_columns)
            nodes_in_row = min(max_columns, len(stage_nodes) - row * max_columns)
            row_width = (nodes_in_row - 1) * column_gap
            positions[node_id] = (
                int(column * column_gap - row_width / 2),
                int(current_y + row * row_gap),
            )
        row_count = max(1, math.ceil(len(stage_nodes) / max_columns))
        current_y += row_count * row_gap + stage_gap

    # The external attacker sits above the first stage.
    if "S0" in positions:
        x, y = positions["S0"]
        positions["S0"] = (x, y - 180)
    return positions


def wrap_label(label: str) -> str:
    raw = label.replace("\\n", "\n")
    return "\n".join(
        wrapped
        for line in raw.splitlines()
        for wrapped in (textwrap.wrap(line, width=25) or [""])
    )


def node_tooltip(label: str, attrs: dict) -> str:
    title = f"{label}\n{STAGE_LABELS.get(stage_of(attrs), '')}\n"
    if attrs.get("cvss"):
        title += f"Score: {attrs['cvss']}\n"
    if attrs.get("note"):
        title += f"\n{textwrap.fill(attrs['note'], width=50)}"
    return title


def add_nodes(net: Network, data: dict, positions: dict[str, tuple[int, int]]) -> None:
    for node_id, attrs in data["nodes"].items():
        kind = attrs.get("kind", "state")
        style = KIND_STYLE.get(kind, KIND_STYLE["state"])
        label = wrap_label(attrs["label"])
        x, y = positions[node_id]
        net.add_node(
            node_id, label=label, title=node_tooltip(label, attrs),
            x=x, y=y, fixed=True, stageIndex=stage_of(attrs),
            color={
                "background": style["color"], "border": style["border"],
                "highlight": {"background": "#ffd700", "border": "#b45309"},
            },
            shape=style["shape"], size=NODE_SIZE.get(kind, DEFAULT_NODE_SIZE),
        )


def add_edges(net: Network, data: dict) -> None:
    for edge in data["edges"]:
        weight = edge.get("weight", 1)
        net.add_edge(
            edge["from"], edge["to"], label=f"{weight:.1f}",
            title=f"Weight: {weight:.1f}\n{edge.get('source', '')}",
            width=max(1.2, 3.5 - weight * 0.25),
            color={"color": "#6B7280", "highlight": "#FBBF24", "opacity": 0.24},
        )


def build_network(data: dict) -> Network:
    net = Network(
        height="100vh", width="100%", directed=True,
        bgcolor="#0d1117", font_color="#e6edf3", cdn_resources="in_line",
        heading=(
            "<h2 id='mytitle' style='color:#000000;text-align:center'>"
            "Attack Graph - Windows Kernel Attack Paths</h2>"
            "<style>h2:not(#mytitle){display:none}</style>"
        ),
    )
    net.set_options(VIS_OPTIONS)
    add_nodes(net, data, stage_positions(data))
    add_edges(net, data)
    return net


def read_template(name: str) -> str:
    return (TEMPLATE_DIR / name).read_text(encoding="utf-8")


def build_highlight_panel(paths: list[dict]) -> str:
    if not paths:
        return ""
    # "<" is escaped so path data cannot close the surrounding <script>.
    paths_json = json.dumps(paths, ensure_ascii=False).replace("<", "\\u003c")
    return read_template("panel.html").replace("__PATHS_DATA__", paths_json)


def build_stage_bands() -> str:
    labels = json.dumps(STAGE_LABELS, ensure_ascii=False)
    return read_template("stage_bands.html").replace("__STAGE_LABELS__", labels)


def insert_before_body_end(html: str, fragment: str) -> str:
    if "</body>" in html:
        return html.replace("</body>", fragment + "\n</body>")
    return html + fragment


def remove_duplicate_title(html: str) -> str:
    """Pyvis emits its title block twice; drop the second."""
    blocks = list(re.finditer(r"<center>\s*<h1>.*?</h1>\s*</center>", html, re.DOTALL))
    if len(blocks) >= 2:
        return html[:blocks[1].start()] + html[blocks[1].end():]
    return html


def write_html(net: Network, panel_html: str, path: Path) -> None:
    """Write a self-contained page: no external scripts or stylesheets."""
    html = net.generate_html()
    html = re.sub(r'<link[^>]+href="https?://[^>]+>', "", html)
    html = re.sub(r'<script[^>]+src="https?://[^>]+>\s*</script>', "", html)

    css = f"<style>\n{read_template('page.css')}</style>\n"
    html = html.replace("</head>", css + "\n</head>")
    # Expose the network so the panel scripts can reach it.
    html = html.replace("return network;", "window.network = network; return network;")
    html = remove_duplicate_title(html)
    if panel_html:
        html = insert_before_body_end(html, panel_html)
    html = insert_before_body_end(html, build_stage_bands())

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")


def main() -> None:
    data = load_data(JSON_PATH)
    paths = [p for p in load_paths(PATHS_JSON_PATH)
             if re.fullmatch(r"PATH(?:10|[1-9])", p.get("id", ""))]

    write_html(build_network(data), build_highlight_panel(paths), HTML_PATH)

    print(f"HTML saved: {HTML_PATH}")
    if paths:
        print(f"Highlight panel: {len(paths)} paths loaded.")
    else:
        print("No paths.json found: run analyze_full.py first.")


if __name__ == "__main__":
    main()
