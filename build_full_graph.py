"""Build the Chapter 4 Windows attack graph.

Start from the original node and edge definitions, then apply the documented
feasibility corrections (see apply_corrections). Original node IDs and
heuristic weights are preserved.

Writes output/full_graph_data.json. Pass --neo4j to also load the graph into Neo4j.
"""

from __future__ import annotations

import json
import math
import os
import sys
from collections import deque
from pathlib import Path
from typing import NamedTuple

import networkx as nx

# Neo4j is optional; JSON generation remains available without it.
try:
    from neo4j import GraphDatabase
    from neo4j.exceptions import DriverError, Neo4jError
except ImportError:  # pragma: no cover - optional runtime dependency
    GraphDatabase = None
    DriverError = Neo4jError = Exception  # type: ignore[assignment,misc]

PROJECT_ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = PROJECT_ROOT / "output"
JSON_PATH = OUTPUT_DIR / "full_graph_data.json"

# Neo4j settings come from the environment.
NEO4J_URI = os.environ.get("NEO4J_URI", "neo4j://localhost:7687")
NEO4J_USER = os.environ.get("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("NEO4J_PASSWORD", "password")

# Main objective for Neo4j minimum-path highlighting.
SOURCE_ID = "S0"
MAIN_GOAL_ID = "G1"  # EDR Blinded


def attacker_cost(cvss: float) -> float:
    """Return the legacy heuristic weight, W = 10 - input score, rounded to one decimal.
    This is not a measured time, probability or exploitability estimate."""
    if isinstance(cvss, bool) or not isinstance(cvss, (float, int)) or not math.isfinite(cvss) or not 0 <= cvss <= 10:
        raise ValueError("Input score must be a finite number between 0 and 10")
    return round(10 - cvss, 1)


# Original nodes: (ID, label, stage, kind, input score, note).
NODES: list[tuple[str, dict]] = [
    # Stage 0: Initial access.
    ("S0", {
        "label": "EXTERNAL\n(Outside Attacker)",
        "stage": 0,
        "kind": "entry",
        "cvss": "",
        "note": "Malicious email. Most common APT vector.",
    }),
    ("A0a", {
        "label": "Phishing/Spear-phishing\n[T1566]",
        "stage": 0,
        "kind": "state",
        "cvss": "",
        "note": "Malicious email. Most common APT vector.",
    }),
    ("A0b", {
        "label": "Exploit Public-Facing Application\n[T1190] CVE-2021-44228",
        "stage": 0,
        "kind": "state",
        "cvss": "9.8",
        "note": "Log4Shell. RCE from Internet. CVSS 9.8 NVD.",
    }),
    ("A0c", {
        "label": "Stolen Credentials\n[T1078]",
        "stage": 0,
        "kind": "state",
        "cvss": "",
        "note": "Valid accounts purchased or exfiltrated.",
    }),
    ("A0d", {
        "label": "Supply Chain Compromise\n[T1195]",
        "stage": 0,
        "kind": "state",
        "cvss": "",
        "note": "Compromised software package/update.",
    }),
    ("N0", {
        "label": "UserAccount.userRights\n(Ring 3 — foothold)",
        "stage": 0,
        "kind": "state",
        "cvss": "",
        "note": "System entry point.",
    }),

    # Stage 1: Alternative account privilege transitions.
    ("T1a", {
        "label": "Token Impersonation\n[T1134] SeDebugPrivilege",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "CVE-2021-1732 CVSS 7.8. SYSTEM token from privileged process.",
    }),
    ("T1b", {
        "label": "Potato Attack\n[T1134.001] SeImpersonate",
        "stage": 1,
        "kind": "state",
        "cvss": "7.0",
        "note": "PrintSpoofer, JuicyPotato. CVSS-equiv 7.0.",
    }),
    ("T1c", {
        "label": "AlwaysInstallElevated\n[T1548.002]",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "Misconfigured policy: MSI as SYSTEM. CVSS-equiv 7.8.",
    }),
    ("T1d", {
        "label": "Weak Service Permissions\n[T1574.010]",
        "stage": 1,
        "kind": "state",
        "cvss": "7.3",
        "note": "Service binary replacement. CVSS-equiv 7.3.",
    }),

    # Stage 1: Original kernel-access vectors.
    ("N1a", {
        "label": "BYOVD CVE-2019-16098\nMSI RTCore64.sys",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "CVSS 7.8 NVD. Arbitrary R/W kernel mem. BlackByte ransomware.",
    }),
    ("N1b", {
        "label": "BYOVD CVE-2021-21551\nDell DBUtil_2_3.sys",
        "stage": 1,
        "kind": "state",
        "cvss": "8.8",
        "note": "CVSS 8.8 NVD. 100M+ Dell devices. Lazarus APT 2021. CISA KEV.",
    }),
    ("N1c", {
        "label": "BYOVD CVE-2015-2291\nIntel IQVW64.sys",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "CVSS 7.8 NVD. CISA KEV. Scattered Spider 2022-2023.",
    }),
    ("N1d", {
        "label": "BYOVD CVE-2018-19320\nGigabyte gdrv.sys",
        "stage": 1,
        "kind": "state",
        "cvss": "8.8",
        "note": "CVSS 8.8 NVD. Physical mem R/W. RobbinHood ransomware 2019.",
    }),
    ("N1e", {
        "label": "BYOVD CVE-2022-3699\nLenovo LDD driver",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "CVSS 7.8 NVD. CWE-787 OOB write. Metasploit module available.",
    }),
    ("N1f", {
        "label": "BYOVD CVE-2024-1853\nZemana zamguard64.sys",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "CVSS 7.8 NVD. Terminator EDR killer, Qilin ransomware 2024.",
    }),
    ("N1g", {
        "label": "BYOVD mhyprot2.sys\nGenshin Impact anti-cheat",
        "stage": 1,
        "kind": "state",
        "cvss": "7.8",
        "note": "Estimated 7.8. MS signed. No CVE: legitimate functionality abuse.",
    }),
    ("N1h", {
        "label": "BYOVD procexp.sys\nSysinternals (AuKill)",
        "stage": 1,
        "kind": "state",
        "cvss": "6.5",
        "note": "Estimated 6.5. No CVE: legitimate MS tool. AuKill 2023.",
    }),
    ("N1i", {
        "label": "Pre-existing OEM Driver\n(anti-cheat/HW utility)",
        "stage": 1,
        "kind": "state",
        "cvss": "7.0",
        "note": "Estimated 7.0. E.g. Vanguard, other anti-cheats. No dropping.",
    }),
    ("N1j", {
        "label": "Direct Kernel Exploit\nCVE-2021-34527 PrintNightmare",
        "stage": 1,
        "kind": "state",
        "cvss": "8.8",
        "note": "CVSS 8.8 NVD. Windows Print Spooler RCE+LPE.",
    }),
    ("N1k", {
        "label": "Stolen/Compromised\nSigning Certificate",
        "stage": 1,
        "kind": "state",
        "cvss": "6.5",
        "note": "Estimated 6.5. Malicious driver signed with stolen cert (Winnti APT).",
    }),
    ("N1l", {
        "label": "Bootkit CVE-2023-24932\nSecure Boot Bypass",
        "stage": 1,
        "kind": "state",
        "cvss": "6.7",
        "note": "CVSS 6.7 NVD. BlackLotus. First bootkit on patched Win11.",
    }),
    ("N1m", {
        "label": "Hypervisor Exploit\nRing -1 (0-day)",
        "stage": 1,
        "kind": "state",
        "cvss": "9.0",
        "note": "Estimated 9.0. Extremely rare. Higher privilege than Kernel itself.",
    }),
    ("N1n", {
        "label": "Physical DMA Attack\nThunderbolt/PCIe",
        "stage": 1,
        "kind": "state",
        "cvss": "6.8",
        "note": "Estimated 6.8. Physical access to machine required.",
    }),

    # Stage 1: Defensive controls.
    ("F_DSE", {
        "label": "GATE: DSE\nDriver Signature Enforcement",
        "stage": 1,
        "kind": "fail",
        "cvss": "",
        "note": "MS signature verification. Blocks unsigned or blocklisted drivers.",
    }),
    ("F_WDAC", {
        "label": "GATE: WDAC/Blocklist MS\nDriver vulnerability blocklist",
        "stage": 1,
        "kind": "fail",
        "cvss": "",
        "note": "Microsoft blocklist: 300+ known BYOVD drivers blocked.",
    }),
    ("F_IOMMU", {
        "label": "GATE: IOMMU\nKernel DMA Protection",
        "stage": 1,
        "kind": "fail",
        "cvss": "",
        "note": "Blocks DMA via PCIe/Thunderbolt if VBS is enabled.",
    }),

    # Stage 2: Kernel capability and defensive controls.
    ("N2", {
        "label": "Ring0.CodeExecution\n(Ring3 → Ring0)",
        "stage": 2,
        "kind": "state",
        "cvss": "",
        "note": "Privileged transition. Kernel mode reached.",
    }),
    ("F_HVCI", {
        "label": "GATE: HVCI\nHV-Protected Code Integrity",
        "stage": 2,
        "kind": "fail",
        "cvss": "",
        "note": "Blocks unsigned Kernel code even post-loading.",
    }),
    ("F_PG", {
        "label": "GATE: PatchGuard\nKernel Patch Protection → BSOD",
        "stage": 2,
        "kind": "fail",
        "cvss": "",
        "note": "Verifies SSDT, IDT, GDT, LSTAR. Immediate BSOD if altered.",
    }),

    # Stage 3: Consolidation and evasion.
    ("N3a", {
        "label": "DKOM Process Hidden\n[T1014]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Removal from ActiveProcessLinks. Invisible to Task Manager and user-mode EDR.",
    }),
    ("N3b", {
        "label": "SSDT Hooking\n[T1014]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Syscall interception. PatchGuard risk on monitored structures.",
    }),
    ("N3c", {
        "label": "ETW Patching\nEtwEventWrite→RET [T1562.006]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "In-memory ETW patch. Blind telemetry. Not monitored by PatchGuard.",
    }),
    ("N3d", {
        "label": "EDR Kernel Callbacks Removal\n[T1562.001]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Removes PsSetLoadImageNotifyRoutine. EDR without notifications.",
    }),
    ("N3e", {
        "label": "EDR Minifilter IRP Hook\n[T1562]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "I/O interception of the EDR minifilter driver.",
    }),
    ("N3f", {
        "label": "PPL Bypass\n[T1562]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Revokes PPL protection from AV/EDR process.",
    }),
    ("N3g", {
        "label": "Direct EDR Kill from Kernel\n[T1562.001]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Kernel termination of EDR process, invisible to Windows APIs.",
    }),
    ("N3h", {
        "label": "Rootkit Persistence\n[T1547.006]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Malicious auto-start driver in registry.",
    }),
    ("N3i", {
        "label": "Post-Ring0 Bootkit\n[T1542.003]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "MBR/VBR/UEFI write for pre-OS persistence.",
    }),
    ("N3j", {
        "label": "Kernel Credential Dump\n[T1003.001] LSASS",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Direct LSASS mem read from Kernel. Invisible to EDRs.",
    }),
    ("N3k", {
        "label": "Network Connection Hiding\n[T1070]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Removes connections from Kernel structures: invisible to netstat.",
    }),
    ("N3l", {
        "label": "Registry Key Hiding\n[T1112]",
        "stage": 3,
        "kind": "state",
        "cvss": "",
        "note": "Hiding registry keys via Kernel HIVE structures.",
    }),
    ("F_EDR", {
        "label": "GATE: EDR Behavioural Detection",
        "stage": 3,
        "kind": "fail",
        "cvss": "",
        "note": "Behavioral detection before goal is reached.",
    }),

    # Stage 4: The four original objectives.
    ("G1", {
        "label": "EDR Blinded\n[MAIN GOAL]",
        "stage": 4,
        "kind": "goal",
        "cvss": "",
        "note": "Defensive telemetry completely disabled.",
    }),
    ("G2", {
        "label": "Credential Theft\n[GOAL]",
        "stage": 4,
        "kind": "goal",
        "cvss": "",
        "note": "NTLM hash, Kerberos tickets, cleartext credentials.",
    }),
    ("G3", {
        "label": "Total Persistence\n[GOAL]",
        "stage": 4,
        "kind": "goal",
        "cvss": "",
        "note": "Rootkit/bootkit: survives reboot and reinstallation.",
    }),
    ("G4", {
        "label": "Ransomware / Impact\n[GOAL]",
        "stage": 4,
        "kind": "goal",
        "cvss": "",
        "note": "Asset encryption with blind EDR: no alerts during deploy.",
    }),
]


def build_graph() -> nx.DiGraph:
    """Build the original weighted graph, then apply the documented semantic corrections."""
    graph = nx.DiGraph()

    for node_id, attrs in NODES:
        graph.add_node(node_id, **attrs)

    def edge(src_id: str, dst_id: str, weight: float, source: str = "") -> None:
        graph.add_edge(src_id, dst_id, weight=round(weight, 1), source=source)

    # Initial access to the original foothold.
    edge("S0", "A0a", 4.0)
    edge("S0", "A0b", attacker_cost(9.8), "CVE-2021-44228 CVSS 9.8")
    edge("S0", "A0c", 3.5)
    edge("S0", "A0d", 6.0)
    # Original initial-access edges; explicit initial privilege is applied below.
    for access in ("A0a", "A0b", "A0c", "A0d"):
        edge(access, "N0", 0.5)

    # Original token transitions; corrected privilege states are applied below.
    edge("N0", "T1a", attacker_cost(7.8), "CVE-2021-1732 CVSS 7.8")
    edge("N0", "T1b", attacker_cost(7.0))
    edge("N0", "T1c", attacker_cost(7.8))
    edge("N0", "T1d", attacker_cost(7.3))
    for token in ("T1a", "T1b", "T1c", "T1d"):
        edge(token, "N0", 0.1)

    # Original kernel-access entry edges; prerequisites are corrected below.
    ring0_vectors = [
        ("N1a", 7.8), ("N1b", 8.8), ("N1c", 7.8), ("N1d", 8.8),
        ("N1e", 7.8), ("N1f", 7.8), ("N1g", 7.8), ("N1h", 6.5),
        ("N1i", 7.0), ("N1j", 8.8), ("N1k", 6.5), ("N1l", 6.7),
        ("N1m", 9.0), ("N1n", 6.8),
    ]
    for node_id, cvss in ring0_vectors:
        edge("N0", node_id, attacker_cost(cvss))

    # Signature admission check.
    for node_id in ("N1a", "N1b", "N1c", "N1d", "N1e", "N1f", "N1g", "N1i"):
        edge(node_id, "F_DSE", 0.5)
    edge("N1h", "F_DSE", 0.2)  # Legacy signed-tool edge weight

    # Driver admission policy branches.
    for node_id in ("N1a", "N1c", "N1d"):
        edge(node_id, "F_WDAC", 0.3)

    # Original control and alternate branches; blocked outcomes become terminal below.
    edge("F_DSE", "N2", 1.0)
    edge("F_WDAC", "N2", 3.0)
    for node_id in ("N1j", "N1k"):
        edge(node_id, "N2", 1.0)
    edge("N1l", "N2", 0.5)
    edge("N1m", "N2", 0.5)
    edge("N1n", "F_IOMMU", 0.5)
    edge("F_IOMMU", "N2", 3.0)

    # Conditional HVCI block.
    edge("N2", "F_HVCI", 0.5)
    edge("F_HVCI", "N3b", 3.5)
    edge("F_HVCI", "N3c", 3.5)

    # Original consolidation edges; capability requirements are applied below.
    stage3_techniques = [
        ("N3a", 1.5), ("N3b", 1.5), ("N3c", 1.2), ("N3d", 1.8),
        ("N3e", 2.0), ("N3f", 2.2), ("N3g", 1.8), ("N3h", 2.5),
        ("N3i", 3.0), ("N3j", 1.8), ("N3k", 2.0), ("N3l", 2.2),
    ]
    for node_id, weight in stage3_techniques:
        edge("N2", node_id, weight)

    # Conditional PatchGuard interruption and EDR response.
    edge("N3b", "F_PG", 0.4)
    edge("N3d", "F_EDR", 0.4)
    edge("N3e", "F_EDR", 0.5)

    # Original objective edges and chained impact.
    for node_id in ("N3c", "N3d", "N3f", "N3g", "N3e"):
        edge(node_id, "G1", 0.5)
    edge("N3j", "G2", 0.5)
    edge("N3a", "G2", 1.0)
    edge("N3h", "G3", 0.5)
    edge("N3i", "G3", 0.5)
    edge("G1", "G4", 1.0)
    edge("G2", "G4", 1.5)
    # These continuations after a block are removed by apply_corrections.
    edge("F_PG", "G1", 6.0)
    edge("F_EDR", "G1", 5.0)

    apply_corrections(graph)
    validate_graph(graph)
    return graph


# ---------------------------------------------------------------------------
# Semantic corrections
#
# build_graph() creates the original graph. The functions below then adjust it
# so that every transition respects account privilege, kernel capabilities and
# defensive outcomes. Node IDs and original weights are never changed.
# ---------------------------------------------------------------------------

INITIAL_ACCESS_IDS = ("A0a", "A0b", "A0c", "A0d")
TOKEN_IDS = ("T1a", "T1b", "T1c", "T1d")
KERNEL_VECTOR_IDS = tuple(f"N1{letter}" for letter in "abcdefghijklmn")
CONSOLIDATION_IDS = tuple(f"N3{letter}" for letter in "abcdefghijkl")

# Vectors that start from a standard user instead of an elevated account.
USER_LEVEL_VECTORS = {"N1i", "N1j", "N1n"}
# Terminal outcomes: once reached, the attack stops.
TERMINAL_CONTROLS = ("F_WDAC", "F_IOMMU", "F_HVCI", "F_PG", "F_EDR")
# Nodes whose scope limits where they may appear in a path.
RESTRICTED_SCOPES = {"hypothetical", "needs_specification", "physical_access"}


def new_node_attrs(**attrs) -> dict:
    """Attributes shared by every node added by the corrections."""
    return {"cvss": "", "scope": "conceptual", "requires_caps": [],
            "provides_caps": [], "pending_caps": [], **attrs}


def apply_corrections(graph: nx.DiGraph) -> nx.DiGraph:
    """Apply every documented correction, in order, to the freshly built graph."""
    graph.graph.update(
        revision="original_base_minimal_corrections",
        lab_status="NOT_EXECUTED",
        interpretation="Conditional conceptual graph; not one measured Windows configuration",
        legacy_ids_retained=47,
    )
    add_default_node_attributes(graph)
    split_account_privileges(graph)
    require_token_prerequisites(graph)
    route_kernel_vectors_through_admin(graph)
    make_printnightmare_return_system(graph)
    describe_kernel_capabilities(graph)
    model_signature_admission(graph)
    make_blocking_controls_terminal(graph)
    model_preloaded_component(graph)
    require_capabilities_for_consolidation(graph)
    condition_goal_edges(graph)
    soften_overstated_notes(graph)
    annotate_edges(graph)
    return graph


def add_default_node_attributes(graph: nx.DiGraph) -> None:
    """Give each original node the scope and capability fields used later."""
    for attrs in graph.nodes.values():
        attrs.update(scope="conceptual", requires_caps=[], provides_caps=[], pending_caps=[])
        if attrs.get("cvss"):
            attrs["score_provenance"] = (
                "Legacy input retained; verification pending unless separately documented"
            )


def split_account_privileges(graph: nx.DiGraph) -> None:
    """Replace the single foothold with user, administrator and SYSTEM states.

    Initial elevated access is an explicit assumption, not a demonstrated escalation.
    """
    graph.nodes["N0"]["label"] = "Standard-user foothold\n(Ring 3)"
    graph.nodes["N0"]["privilege"] = "user"
    graph.add_node("N0_ADMIN", **new_node_attrs(
        label="Elevated administrator\n(User-mode code)", stage=1, kind="state",
        note="Account privilege is not kernel code execution.", privilege="admin"))
    graph.add_node("N0_SYSTEM", **new_node_attrs(
        label="SYSTEM account\n(User-mode code)", stage=1, kind="state",
        note="Account privilege is not kernel code execution.", privilege="system"))

    for access in INITIAL_ACCESS_IDS:
        graph.edges[access, "N0"]["requires"] = {"initial_privilege": "user"}
        for target, privilege in (("N0_ADMIN", "admin"), ("N0_SYSTEM", "system")):
            graph.add_edge(
                access, target, weight=0.5,
                source="Declared initial-access privilege; not a demonstrated escalation",
                requires={"initial_privilege": privilege})


def require_token_prerequisites(graph: nx.DiGraph) -> None:
    """Token escalation ends in SYSTEM (not back at N0) and needs explicit prerequisites."""
    for token in TOKEN_IDS:
        graph.remove_edge(token, "N0")
        graph.add_edge(token, "N0_SYSTEM", weight=0.1, source="Privilege state retained")

    # T1a needs an administrator holding the debug privilege, so it starts at N0_ADMIN.
    graph.remove_edge("N0", "T1a")
    graph.add_edge("N0_ADMIN", "T1a", weight=2.2,
                   source="Legacy conventional weight; not CVE-2021-1732",
                   requires={"debug_privilege_and_token_access": True})
    graph.nodes["T1a"]["cvss"] = ""
    graph.nodes["T1a"]["note"] = (
        "Token manipulation requires the relevant privileges and accessible token. "
        "No unrelated CVE score is asserted.")

    prerequisites = {
        "T1b": "impersonation_prerequisites_met",
        "T1c": "elevated_installer_policy_present",
        "T1d": "weak_service_permissions_present",
    }
    for token, condition in prerequisites.items():
        graph.edges["N0", token]["requires"] = {condition: True}


def route_kernel_vectors_through_admin(graph: nx.DiGraph) -> None:
    """Move most kernel-access vectors from N0 to an elevated account."""
    for vector in KERNEL_VECTOR_IDS:
        edge_data = dict(graph.edges["N0", vector])
        graph.remove_edge("N0", vector)
        sources = ["N0"] if vector in USER_LEVEL_VECTORS else ["N0_ADMIN", "N0_SYSTEM"]
        for source in sources:
            graph.add_edge(source, vector, **edge_data)


def make_printnightmare_return_system(graph: nx.DiGraph) -> None:
    """PrintNightmare yields a SYSTEM account here, not a kernel primitive."""
    graph.remove_edge("N1j", "N2")
    graph.add_edge("N1j", "N0_SYSTEM", weight=1.0,
                   source="Conditional SYSTEM access, not direct kernel execution",
                   requires={"print_spooler_vulnerability_and_prerequisites": True})
    graph.nodes["N1j"]["label"] = "PrintNightmare\nCVE-2021-34527 → SYSTEM"


def describe_kernel_capabilities(graph: nx.DiGraph) -> None:
    """Keep N2, but record which primitive each vector would provide.

    The primitive is carried along the path (see advance) instead of assuming
    that every vector grants full kernel code execution.
    """
    graph.nodes["N2"]["label"] = "Kernel access capability\n(See path requirements)"
    graph.nodes["N2"]["note"] = (
        "Read/write primitives, process termination and code execution are distinct capabilities.")

    read_write = ["N1a", "N1b", "N1c", "N1d", "N1e", "N1f", "N1g", "N1i", "N1n"]
    for vector in read_write:
        graph.nodes[vector]["pending_caps"] = ["kernel_read", "kernel_write"]
    graph.nodes["N1h"]["pending_caps"] = ["process_termination"]

    for vector in ("N1k", "N1l", "N1m"):
        graph.nodes[vector]["pending_caps"] = ["kernel_read", "kernel_write", "kernel_execution"]
        graph.nodes[vector]["scope"] = "hypothetical"
    graph.nodes["N1i"]["scope"] = "needs_specification"
    graph.nodes["N1n"]["scope"] = "physical_access"

    graph.nodes["N1i"]["note"] = (
        "Generic preloaded OEM component retained; identify its version, device access and "
        "primitive before laboratory use. No vulnerability of a named anti-cheat is inferred.")
    graph.nodes["N1m"]["note"] = (
        "Hypothetical hypervisor branch retained for the conceptual diagram; "
        "excluded from default minima.")
    graph.nodes["N1l"]["note"] = (
        "Secure Boot bypass alone does not establish kernel execution; "
        "this branch assumes a compatible bootkit payload.")

    graph.edges["N1l", "N2"]["requires"] = {
        "compatible_bootkit_payload_available": True, "secure_boot_bypass_supported": True}
    graph.edges["N1k", "N2"]["requires"] = {"signing_and_kernel_payload_requirements_met": True}
    graph.edges["N1m", "N2"]["requires"] = {"hypothetical_hypervisor_exploit_available": True}


def model_signature_admission(graph: nx.DiGraph) -> None:
    """F_DSE is a check that may pass; the new B_DSE node is the terminal rejection."""
    graph.nodes["F_DSE"]["kind"] = "check"
    graph.nodes["F_DSE"]["note"] = "Admission check. Passing a signed driver is not disabling DSE."
    graph.add_node("B_DSE", **new_node_attrs(
        label="DSE rejection\n[BLOCKED]", stage=1, kind="fail",
        note="Terminal signature-admission rejection."))
    graph.edges["F_DSE", "N2"]["requires"] = {
        "signature_admission_passed": True, "selected_driver_loading_allowed": True}
    graph.add_edge("F_DSE", "B_DSE", weight=0.1, source="Declared rejection outcome",
                   requires={"signature_admission_passed": False})


def make_blocking_controls_terminal(graph: nx.DiGraph) -> None:
    """A blocked outcome ends the path: remove every edge leaving a control."""
    for control in TERMINAL_CONTROLS:
        graph.remove_edges_from(list(graph.out_edges(control)))

    for driver in ("N1a", "N1c", "N1d"):
        graph.edges[driver, "F_WDAC"]["requires"] = {
            "selected_driver_loading_allowed": False, "matching_enforced_driver_policy": True}

    graph.edges["N1n", "F_IOMMU"]["requires"] = {
        "physical_access_available": True, "selected_dma_access_allowed": False}
    graph.add_edge("N1n", "N2", weight=3.0,
                   source="Conditional physical branch; not part of the VM laboratory",
                   requires={"physical_access_available": True,
                             "selected_dma_access_allowed": True})

    graph.edges["N2", "F_HVCI"]["requires"] = {
        "selected_kernel_operation_allowed": False, "hvci_blocks_selected_operation": True}
    graph.edges["N3b", "F_PG"]["requires"] = {"patchguard_blocks_selected_modification": True}
    for technique in ("N3d", "N3e"):
        graph.edges[technique, "F_EDR"]["requires"] = {"edr_blocks_selected_action": True}


def model_preloaded_component(graph: nx.DiGraph) -> None:
    """A component already on the host is not a new driver load, so it skips DSE."""
    graph.remove_edge("N1i", "F_DSE")
    graph.add_edge("N1i", "N2", weight=1.0, source="Preloaded component hypothesis",
                   requires={"preloaded_component_available": True,
                             "component_device_accessible": True,
                             "component_primitive_supported": True})


def require_capabilities_for_consolidation(graph: nx.DiGraph) -> None:
    """Each stage-3 technique needs the capability it relies on."""
    for technique in ("N3a", "N3b", "N3c", "N3d", "N3e", "N3f", "N3k", "N3l"):
        graph.nodes[technique]["requires_caps"] = ["kernel_write"]
    graph.nodes["N3j"]["requires_caps"] = ["kernel_read"]
    graph.nodes["N3g"]["requires_any_caps"] = [
        "process_termination", "kernel_write", "kernel_execution"]
    graph.nodes["N3h"]["requires_caps"] = ["kernel_execution"]
    graph.nodes["N3i"]["requires_caps"] = ["kernel_execution"]

    for technique in CONSOLIDATION_IDS:
        graph.edges["N2", technique]["requires"] = {
            "selected_kernel_operation_allowed": True,
            f"{technique}_implementation_supported": True}


def condition_goal_edges(graph: nx.DiGraph) -> None:
    """Reaching an objective depends on an explicit condition, not on the edge alone."""
    for technique in ("N3c", "N3d", "N3f", "N3g", "N3e"):
        graph.edges[technique, "G1"]["requires"] = {
            "edr_blocks_selected_action": False,
            "selected_telemetry_effect_observed_in_model": True}
    graph.edges["N3j", "G2"]["requires"] = {"selected_credential_memory_accessible": True}
    graph.edges["N3h", "G3"]["requires"] = {"persistence_payload_and_boot_conditions_met": True}
    graph.edges["N3i", "G3"]["requires"] = {"bootkit_persistence_conditions_met": True}
    graph.edges["G1", "G4"]["requires"] = {"subsequent_impact_action_available": True}
    graph.edges["G2", "G4"]["requires"] = {"subsequent_impact_action_available": True}


def soften_overstated_notes(graph: nx.DiGraph) -> None:
    """Rewrite original notes that claimed more than the model can support."""
    notes = {
        "N3c": "Kernel telemetry modification is an explicit hypothesis here. A user-mode "
               "EtwEventWrite patch does not prove this transition or complete EDR blindness.",
        "F_PG": "Terminal interruption hypothesized for the selected protected modification; "
                "attribution and timing require dump evidence.",
        "F_WDAC": "Requires a matching policy in enforcement; driver name alone does not "
                  "prove a match.",
        "F_IOMMU": "Requires relevant hardware, settings and a selected DMA operation; "
                   "not inferred from VBS alone.",
        "F_HVCI": "Terminal hypothesis for an operation blocked by the measured HVCI configuration.",
        "G1": "Original objective label retained. Reaching it is a model prediction, "
              "not proof of complete loss of EDR visibility.",
        "G3": "Original objective label retained. Persistence scope must be defined; "
              "surviving reinstallation is not assumed.",
        "G4": "Conceptual impact goal, not an executed ransomware operation or proof of "
              "absent alerts.",
    }
    for node_id in ("N3a", "N3g", "N3j"):
        notes[node_id] = ("Specific effect and observability depend on the implementation, "
                          "Windows build and defensive product; verify independently.")
    for node_id, note in notes.items():
        graph.nodes[node_id]["note"] = note
    graph.nodes["N3c"]["label"] = "ETW Patching\n[T1562.006]"


def annotate_edges(graph: nx.DiGraph) -> None:
    """Make sure every edge declares its conditions, weight meaning and provenance."""
    for _, _, attrs in graph.edges(data=True):
        attrs.setdefault("requires", {})
        attrs["metric_basis"] = (
            "Legacy weight retained as a declared heuristic; not time, money or probability")
        if not attrs.get("source"):
            attrs["source"] = "Original conventional weight"


# ---------------------------------------------------------------------------
# Feasibility engine
#
# A path is feasible only if, at every step, the attacker's account privilege,
# acquired kernel capabilities and accumulated conditions allow the next node.
# That "state" is tracked alongside the node, so Dijkstra runs on states, not
# on bare node IDs.
# ---------------------------------------------------------------------------

class PathState(NamedTuple):
    """What the attacker holds after reaching a node."""
    node: str
    privilege: str
    capabilities: tuple[str, ...]
    pending: tuple[str, ...]  # primitives granted once N2 is reached
    conditions: tuple[tuple[str, object], ...]  # assumptions accumulated on the way


def starting_state() -> PathState:
    return PathState("S0", "none", (), (), ())


def advance(graph: nx.DiGraph, state: PathState, destination: str,
            edge: dict, include_hypothetical: bool) -> PathState | None:
    """Return the state after moving along `edge`, or None if the move is not allowed."""
    if graph.nodes[state.node].get("kind") == "fail":
        return None  # nothing continues after a block
    target = graph.nodes[destination]
    if not include_hypothetical and target.get("scope") in RESTRICTED_SCOPES:
        return None

    # Conditions on the edge must not contradict earlier assumptions.
    conditions = dict(state.conditions)
    for key, value in edge.get("requires", {}).items():
        if key in conditions and conditions[key] != value:
            return None
        conditions[key] = value

    capabilities = set(state.capabilities)
    if not set(target.get("requires_caps", [])) <= capabilities:
        return None
    required_any = target.get("requires_any_caps")
    if required_any and not set(required_any) & capabilities:
        return None

    # Entering N2 turns the pending primitives into real capabilities.
    if destination == "N2":
        capabilities.update(state.pending)
        pending = ()
    else:
        pending = tuple(target.get("pending_caps") or state.pending)

    return PathState(destination, target.get("privilege", state.privilege),
                     tuple(sorted(capabilities)), pending, tuple(sorted(conditions.items())))


def inspect_path(graph: nx.DiGraph, path: list[str],
                 include_hypothetical: bool = True) -> PathState | None:
    """Walk `path` from S0; return its final state, or None if any step is invalid."""
    if not isinstance(path, (list, tuple)) or len(path) < 2 or path[0] != "S0":
        return None
    if any(not isinstance(node, str) or node not in graph for node in path):
        return None
    if len(set(path)) != len(path):
        return None

    state = starting_state()
    for source, destination in zip(path, path[1:]):
        if not graph.has_edge(source, destination):
            return None
        state = advance(graph, state, destination, graph.edges[source, destination],
                        include_hypothetical)
        if state is None:
            return None
    return state


def best_path(graph: nx.DiGraph, goal: str,
              include_hypothetical: bool = False) -> tuple[list[str] | None, float | None]:
    """Cheapest feasible path from S0 to `goal` using Dijkstra over path states."""
    start = starting_state()
    expanded = nx.DiGraph()
    expanded.add_node(start)
    queue = deque([start])
    seen = {start}

    while queue:
        state = queue.popleft()
        for destination, edge in graph[state.node].items():
            next_state = advance(graph, state, destination, edge, include_hypothetical)
            if next_state is None:
                continue
            expanded.add_edge(state, next_state, weight=edge["weight"])
            if next_state not in seen:
                seen.add(next_state)
                queue.append(next_state)

    distances, paths = nx.single_source_dijkstra(expanded, start, weight="weight")
    candidates = [state for state in distances if state.node == goal]
    if not candidates:
        return None, None
    end = min(candidates, key=distances.get)
    return [state.node for state in paths[end]], round(distances[end], 1)


def count_valid_paths(graph: nx.DiGraph, goal: str, cutoff: int | None = None) -> int:
    """Count simple paths from S0 to `goal` that pass the feasibility checks."""
    return sum(inspect_path(graph, path) is not None
               for path in nx.all_simple_paths(graph, "S0", goal, cutoff=cutoff))


def validate_graph(graph: nx.DiGraph) -> None:
    """Reject blocked outcomes with exits and any non-finite or negative weight."""
    for node_id, attrs in graph.nodes(data=True):
        if attrs.get("kind") == "fail" and graph.out_degree(node_id):
            raise ValueError(f"Blocked outcome has outgoing edges: {node_id}")
    for source, destination, attrs in graph.edges(data=True):
        weight = attrs.get("weight")
        valid = (isinstance(weight, (float, int)) and not isinstance(weight, bool)
                 and math.isfinite(weight) and weight >= 0)
        if not valid:
            raise ValueError(f"Invalid weight: {source} → {destination}")


def save_json(graph: nx.DiGraph, path: Path) -> None:
    """Serialize nodes, edges and model metadata to JSON."""
    payload = {
        "metadata": dict(graph.graph),
        "nodes": {n: dict(graph.nodes[n]) for n in graph.nodes},
        "edges": [{"from": u, "to": v, **graph.edges[u, v]} for u, v in graph.edges],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)


# Optional Neo4j ingestion using the original AttackNode and ATTACKS schema.

KIND_TO_LABEL = {
    "entry": "Entry",
    "state": "State",
    "fail": "Gate",
    "check": "Check",
    "goal": "Goal",
}

CONSTRAINT_QUERY = (
    "CREATE CONSTRAINT attacknode_id IF NOT EXISTS "
    "FOR (n:AttackNode) REQUIRE n.id IS UNIQUE"
)

NODE_MERGE_QUERY = """
UNWIND $rows AS row
MERGE (n:AttackNode {id: row.id})
SET n.name  = row.name,
    n.stage = row.stage,
    n.kind  = row.kind,
    n.cvss  = row.cvss,
    n.note  = row.note,
    n.model_metadata = row.model_metadata
"""

EDGE_MERGE_QUERY = """
UNWIND $rows AS row
MATCH (a:AttackNode {id: row.src})
MATCH (b:AttackNode {id: row.dst})
MERGE (a)-[r:ATTACKS]->(b)
SET r.weight = row.weight,
    r.source = row.source,
    r.assumptions = row.assumptions
"""


class Neo4jConnection:
    def __init__(self, uri: str, user: str, password: str) -> None:
        if GraphDatabase is None:
            raise RuntimeError(
                "The neo4j driver is not installed. Run: pip install neo4j"
            )
        self._driver = GraphDatabase.driver(uri, auth=(user, password))

    def __enter__(self) -> "Neo4jConnection":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        if self._driver is not None:
            self._driver.close()

    def verify_connectivity(self) -> None:
        self._driver.verify_connectivity()

    def run(self, query: str, parameters: dict | None = None) -> list[dict]:
        """Run a parameterized Cypher query and return its records."""
        with self._driver.session() as session:
            return session.run(query, parameters or {}).data()


def _clean(text: str) -> str:
    """Normalize a multiline label to one line."""
    return " ".join(text.replace("\n", " ").split())


def node_rows(graph: nx.DiGraph) -> list[dict]:
    """Prepare node parameter rows for Neo4j UNWIND."""
    rows = []
    for node_id in graph.nodes:
        attrs = graph.nodes[node_id]
        rows.append({
            "id": node_id,
            "name": _clean(attrs["label"]),
            "stage": int(attrs.get("stage", 0)),
            "kind": attrs.get("kind", "state"),
            "cvss": attrs.get("cvss", ""),
            "note": _clean(attrs.get("note", "")),
            "model_metadata": json.dumps(attrs, ensure_ascii=False),
        })
    return rows


def edge_rows(graph: nx.DiGraph) -> list[dict]:
    """Prepare edge parameter rows for Neo4j UNWIND."""
    rows = []
    for u, v in graph.edges:
        data = graph.edges[u, v]
        rows.append({
            "src": u,
            "dst": v,
            "weight": float(data.get("weight", 1)),
            "source": data.get("source", ""),
            "assumptions": json.dumps(data.get("requires", {}), ensure_ascii=False),
        })
    return rows


def ingest_graph(conn: Neo4jConnection, graph: nx.DiGraph) -> None:
    """Synchronize this graph with Neo4j using parameterized queries."""
    # Create the node-ID constraint.
    conn.run(CONSTRAINT_QUERY)

    # Merge the node rows.
    conn.run(NODE_MERGE_QUERY, {"rows": node_rows(graph)})

    conn.run("MATCH (n:AttackNode {id: 'F_DSE'}) REMOVE n:Gate")
    # Assign the fixed type labels.
    for kind, label in KIND_TO_LABEL.items():
        conn.run(f"MATCH (n:AttackNode {{kind: $kind}}) SET n:{label}", {"kind": kind})

    # Synchronize graph edges.
    conn.run("""
MATCH (a:AttackNode)-[r:ATTACKS]->(b:AttackNode)
WHERE a.id IN $ids AND b.id IN $ids
AND NOT any(row IN $rows WHERE row.src = a.id AND row.dst = b.id)
DELETE r
""", {"ids": list(graph), "rows": edge_rows(graph)})
    conn.run(EDGE_MERGE_QUERY, {"rows": edge_rows(graph)})


# Mark the conditional minimum using BEST_PATH relationships and style flags.

# Reset prior markings within this graph.
RESET_BEST_PATH_QUERY = """
MATCH (a:AttackNode)-[bp:BEST_PATH]->(b:AttackNode)
WHERE a.id IN $ids AND b.id IN $ids DELETE bp
"""
RESET_BEST_FLAGS_QUERY = """
MATCH (n:AttackNode) WHERE n.id IN $ids REMOVE n.on_best_path
WITH count(n) AS _
MATCH (a:AttackNode)-[r:ATTACKS]->(b:AttackNode)
WHERE a.id IN $ids AND b.id IN $ids REMOVE r.best
"""

# Mark consecutive minimum-path steps.
FLAG_BEST_PATH_QUERY = """
UNWIND $steps AS step
MATCH (a:AttackNode {id: step.src})
MATCH (b:AttackNode {id: step.dst})
MERGE (a)-[bp:BEST_PATH]->(b)
SET bp.rank = step.rank, bp.goal = $goal, bp.total_cost = $cost
WITH a, b
MATCH (a)-[r:ATTACKS]->(b)
SET r.best = true, a.on_best_path = true, b.on_best_path = true
"""


def flag_best_path(
    conn: Neo4jConnection,
    graph: nx.DiGraph,
    goal_id: str = MAIN_GOAL_ID,
    source_id: str = SOURCE_ID,
) -> tuple[list[str], float]:
    """Compute a feasible conditional minimum and mark it in Neo4j."""
    # Compute a feasible conditional minimum.
    if source_id != "S0":
        raise ValueError("The corrected state model starts at S0")
    best, cost = best_path(graph, goal_id)
    if best is None:
        raise nx.NetworkXNoPath(f"No supported path to {goal_id}")

    # Reset previous markings.
    conn.run(RESET_BEST_PATH_QUERY, {"ids": list(graph)})
    conn.run(RESET_BEST_FLAGS_QUERY, {"ids": list(graph)})

    # Prepare consecutive steps with their path order.
    steps = [
        {"src": best[i], "dst": best[i + 1], "rank": i + 1}
        for i in range(len(best) - 1)
    ]
    conn.run(FLAG_BEST_PATH_QUERY, {"steps": steps, "goal": goal_id, "cost": cost})
    return best, cost


# Main program.
def print_summary(graph: nx.DiGraph) -> None:
    """Report conditional paths and the minimum supported path."""
    print(f"Nodes: {graph.number_of_nodes()}, Edges: {graph.number_of_edges()}")
    for goal in ("G1", "G4"):
        print(f"Feasible conditional simple paths S0->{goal}: {count_valid_paths(graph, goal)}")
    path, cost = best_path(graph, "G1")
    if path is None:
        print("No supported path to G1")
        return
    print(f"Minimum supported path to G1, heuristic cost={cost:.1f}")
    print(" -> ".join(path))
    print("Laboratory status: NOT_EXECUTED")


def main() -> None:
    """Build the graph, save it as JSON and optionally load it into Neo4j."""
    # Build the graph using the original weight values.
    graph = build_graph()

    # Save the graph for the other two scripts.
    save_json(graph, JSON_PATH)

    # Print model results.
    print_summary(graph)

    # Optionally ingest into Neo4j; local outputs remain available on connection failure.
    print(f"\nOutput JSON:  {JSON_PATH}")
    print(f"Neo4j URI:    {NEO4J_URI}  (user: {NEO4J_USER})")
    if "--neo4j" not in sys.argv:
        print("Neo4j ingestion available: python build_full_graph.py --neo4j")
        return
    try:
        with Neo4jConnection(NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD) as conn:
            conn.verify_connectivity()
            ingest_graph(conn, graph)
            best, cost = flag_best_path(conn, graph)
            print(
                f"Ingestion completed: {graph.number_of_nodes()} nodes and "
                f"{graph.number_of_edges()} edges in Neo4j."
            )
            print(
                f"Minimum conditional path marked [:BEST_PATH] towards {MAIN_GOAL_ID} "
                f"(cost {cost:.1f}, {len(best)} nodes):"
            )
            print("  " + " -> ".join(best))
            print(
                "\nNeo4j Bloom: add BEST_PATH to the perspective "
                "to isolate the conditional minimum.\n"
                "Neo4j Browser: MATCH p = ()-[:BEST_PATH]->() RETURN p;"
            )
    except (DriverError, Neo4jError, RuntimeError, OSError) as exc:
        print(
            "\n[NOTICE] Neo4j ingestion failed: "
            f"{type(exc).__name__}: {exc}\n"
            "Check that the database is running at "
            f"{NEO4J_URI} and that credentials (NEO4J_USER / NEO4J_PASSWORD) "
            "are correct. The graph and JSON have still been generated."
        )



if __name__ == "__main__":
    main()
