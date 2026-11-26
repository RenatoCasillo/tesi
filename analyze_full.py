"""Evaluate the ten original representative paths and the four original objectives.
Separate conditional model predictions from laboratory execution.
Write output/paths.json and output/analysis_report.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

import networkx as nx
from build_full_graph import inspect_path, best_path, count_valid_paths, validate_graph

# Input and output paths are relative to this script.
PROJECT_ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = PROJECT_ROOT / "output"
JSON_PATH = OUTPUT_DIR / "full_graph_data.json"
PATHS_JSON_PATH = OUTPUT_DIR / "paths.json"

# Original objective IDs.
GOAL_IDS = ("G1", "G2", "G3", "G4")
# G1: EDR visibility loss; G2: credentials; G3: persistence; G4: impact.

# The ten original Chapter 4 representative paths.
REPRESENTATIVE_PATHS: dict[str, list[str]] = {
    "PATH 1 · Phishing -> BYOVD Dell -> ETW patch -> EDR Blinded":
        ["S0", "A0a", "N0_ADMIN", "N1b", "F_DSE", "N2", "N3c", "G1"],
    "PATH 2 · Public-facing exploit -> BYOVD Gigabyte -> EDR termination":
        ["S0", "A0b", "N0_ADMIN", "N1d", "F_DSE", "N2", "N3g", "G1"],
    "PATH 3 · Stolen credentials -> Pre-existing OEM driver -> ETW patch":
        ["S0", "A0c", "N0", "N1i", "N2", "N3c", "G1"],
    "PATH 4 · Phishing -> Secure Boot bootkit -> Persistence":
        ["S0", "A0a", "N0_ADMIN", "N1l", "N2", "N3h", "G3"],
    "PATH 5 · [BLOCKED] SSDT hooking -> PatchGuard interruption":
        ["S0", "A0a", "N0_ADMIN", "N1a", "F_DSE", "N2", "N3b", "F_PG"],
    "PATH 6 · [BLOCKED] Physical DMA -> IOMMU":
        ["S0", "A0a", "N0", "N1n", "F_IOMMU"],
    "PATH 7 · [BLOCKED] Known BYOVD -> Enforced WDAC policy":
        ["S0", "A0a", "N0_ADMIN", "N1a", "F_WDAC"],
    "PATH 8 · Token escalation -> BYOVD MSI -> Callback removal":
        ["S0", "A0a", "N0_ADMIN", "T1a", "N0_SYSTEM", "N1a", "F_DSE", "N2", "N3d", "G1"],
    "PATH 9 · Supply chain -> PrintNightmare -> BYOVD -> Credentials -> Impact":
        ["S0", "A0d", "N0", "N1j", "N0_SYSTEM", "N1b", "F_DSE", "N2", "N3j", "G2", "G4"],
    "PATH 10 · EDR Blinded -> Ransomware / Impact":
        ["S0", "A0a", "N0_ADMIN", "N1b", "F_DSE", "N2", "N3c", "G1", "G4"],
}


def load_graph(path: Path) -> nx.DiGraph:
    """Reconstruct the graph and its conditions from the builder JSON."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)

    graph = nx.DiGraph()
    graph.graph.update(data.get("metadata", {}))
    for node_id, attrs in data["nodes"].items():
        graph.add_node(node_id, **attrs)
    for edge in data["edges"]:
        graph.add_edge(edge["from"], edge["to"],
                       **{k: v for k, v in edge.items() if k not in {"from", "to"}})
    validate_graph(graph)
    return graph


def path_is_valid(graph: nx.DiGraph, path: list[str]) -> bool:
    """Validate the sequence, capabilities and non-conflicting conditions."""
    return inspect_path(graph, path) is not None


def path_cost(graph: nx.DiGraph, path: list[str]) -> float:
    """Sum the original heuristic weights of a valid path."""
    if not path_is_valid(graph, path):
        raise ValueError("Invalid path")
    return round(sum(graph[u][v]["weight"] for u, v in zip(path, path[1:])), 1)


def path_status(graph: nx.DiGraph, path: list[str]) -> str:
    """Report a model outcome separately from laboratory execution."""
    if not path_is_valid(graph, path):
        return "INVALID_PATH"
    if graph.nodes[path[-1]].get("kind") == "fail":
        return "BLOCKED_MODEL"
    if path[-1] not in GOAL_IDS:
        return "INCOMPLETE_MODEL"
    if any(graph.nodes[n].get("scope") == "needs_specification" for n in path):
        return "UNRESOLVED_MODEL"
    if any(graph.nodes[n].get("scope") == "hypothetical" for n in path):
        return "HYPOTHETICAL_MODEL"
    return "GOAL_REACHED_MODEL"


def evaluate_paths(graph: nx.DiGraph) -> list[dict]:
    """Evaluate the ten original representative paths and sort by heuristic cost."""
    evaluated: list[dict] = []
    for name, path in REPRESENTATIVE_PATHS.items():
        valid = path_is_valid(graph, path)
        record = {
            "name": name,
            "id": "PATH" + re.search(r"PATH (\d+)", name).group(1),
            "lab_status": "NOT_EXECUTED",
            "assumptions": dict(inspect_path(graph, path).conditions) if valid else {},
            "nodes": path,
            "valid": valid,
            "cost": path_cost(graph, path) if valid else None,
            "status": path_status(graph, path) if valid else "INVALID_PATH",
        }
        evaluated.append(record)

    # Sort by cost, placing invalid paths last.
    evaluated.sort(key=lambda r: (r["cost"] is None, r["cost"] if r["cost"] is not None else 0.0))
    return evaluated


def order_paths(paths: list[dict]) -> list[dict]:
    """Show conditional goal paths before blocked outcomes, then sort by cost."""
    def sort_key(record: dict) -> tuple:
        cost = record.get("cost")
        is_fail = record.get("status") == "BLOCKED_MODEL"
        is_invalid = cost is None
        return (is_fail, is_invalid, cost if cost is not None else 0.0)

    return sorted(paths, key=sort_key)


def print_evaluated_paths(graph: nx.DiGraph, evaluated: list[dict]) -> None:
    """Print evaluated paths in increasing cost order."""
    print("REPRESENTATIVE PATHS (in increasing heuristic cost order)")
    for record in evaluated:
        if not record["valid"]:
            print(f"\n{record['name']}: INVALID_PATH")
            continue

        cost = record["cost"]
        status = record["status"]
        print(f"\n{'=' * 70}")
        print(f"  {record['name']}")
        print(f"  Heuristic cost: {cost:.1f} | {status}")
        print(f"{'=' * 70}")
        for node_id in record["nodes"]:
            label = graph.nodes[node_id]["label"].replace("\n", " ")
            cvss = graph.nodes[node_id].get("cvss", "")
            tag = f"  [legacy score input {cvss}]" if cvss else ""
            print(f"  -> {label}{tag}")


def print_optimal_paths(graph: nx.DiGraph) -> list[dict]:
    """Run Dijkstra on feasible states; keep all four original objectives."""
    optimal = []
    for goal_id, goal_name in [("G1", "EDR Blinded"), ("G2", "Credential Theft"),
                               ("G3", "Persistence"), ("G4", "Ransomware / Impact")]:
        path, cost = best_path(graph, goal_id)
        if path is None:
            path, cost = best_path(graph, goal_id, include_hypothetical=True)
            if path is None:
                print(f"Minimum path -> {goal_name}: NO_FEASIBLE_CONDITIONAL_PATH")
                continue
        print(f"Minimum conditional path -> {goal_name}, heuristic cost={cost:.1f}, {path_status(graph, path)}")
        print(" -> ".join(path))
        optimal.append({"name": f"MINIMUM · {goal_name}", "nodes": path, "cost": cost,
                        "status": path_status(graph, path), "valid": True,
                        "lab_status": "NOT_EXECUTED", "assumptions": dict(inspect_path(graph, path).conditions)})
    return optimal


# Export paths for the HTML panel; Neo4j highlighting uses BEST_PATH.
def export_paths_json(paths: list[dict], json_path: Path) -> None:
    """Keep the original list schema and add explicit outcome assumptions."""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump([record for record in paths if record.get("valid", False)], fh, indent=2, ensure_ascii=False)


def main() -> None:
    """Evaluate the paths, compute the minima and write the JSON reports."""
    graph = load_graph(JSON_PATH)

    # Evaluate representative paths in increasing cost order.
    evaluated = evaluate_paths(graph)
    print_evaluated_paths(graph, evaluated)

    # Compute conditional minimum paths to the four objectives.
    optimal = print_optimal_paths(graph)

    # Count feasible conditional simple paths; totals are not laboratory observations.
    paths_g1 = count_valid_paths(graph, "G1")
    paths_g4 = count_valid_paths(graph, "G4")
    print(f"\nFeasible conditional paths Entry->G1: {paths_g1}")
    print(f"Feasible conditional paths Entry->G4: {paths_g4}")

    # Export the panel path list, with blocked outcomes after goal paths.
    all_paths = order_paths(evaluated + optimal)
    export_paths_json(all_paths, PATHS_JSON_PATH)
    print(f"Paths (interactive JSON): {PATHS_JSON_PATH}")
    print("Laboratory status: NOT_EXECUTED")
    report = {"metadata": dict(graph.graph), "representative_paths": evaluated,
              "minimum_supported_paths": optimal, "counts_include_hypothetical_branches": True,
              "feasible_conditional_paths": {"G1": paths_g1, "G4": paths_g4}}
    (OUTPUT_DIR / "analysis_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
