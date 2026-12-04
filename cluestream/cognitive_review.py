"""
CLUESTREAM — Offline Deterministic Cognitive Multi-Agent Idea Evaluation Framework.

Provides structured, multi-perspective architectural, security, forensic, and
usability critique for proposed features or investigation improvements.
Operates 100% offline and deterministically without external LLM dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


VERDICTS = ("APPROVE", "APPROVE WITH MODIFICATIONS", "DEFER", "REJECT")


@dataclass
class AgentPerspective:
    role: str
    focus: str
    assessment: str
    concerns: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role": self.role,
            "focus": self.focus,
            "assessment": self.assessment,
            "concerns": self.concerns,
            "recommendations": self.recommendations,
        }


def _has_any(text: str, keywords: tuple) -> bool:
    low = text.lower()
    return any(k in low for k in keywords)


def evaluate_idea(
    title: str,
    description: str,
    *,
    affected_modules: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Evaluate a proposed feature or improvement across 11 specialized review roles."""
    text = f"{title} {description}".strip()
    modules = list(affected_modules or [])

    needs_net = _has_any(text, ("cloud", "api lookup", "virustotal", "external", "internet", "openai", "llm"))
    adds_ml = _has_any(text, ("machine learning", "neural", "ai model", "llm", "black box", "deep learning"))
    touches_ui = _has_any(text, ("ui", "chart", "graph", "tab", "page", "sidebar", "modal"))
    touches_auth = _has_any(text, ("auth", "login", "upload", "web", "server", "cookie", "session", "report"))
    touches_evidence = _has_any(text, ("evidence", "hash", "story", "chain", "correlation", "forensic", "mitre"))
    duplicates_existing = _has_any(text, ("new risk score", "another triage", "parallel engine", "compare runs"))

    perspectives: List[AgentPerspective] = [
        AgentPerspective(
            role="SOC Analyst",
            focus="Investigation usability, alert fatigue, clarity, and speed",
            assessment="Evaluates whether the proposal reduces time-to-understanding during triage.",
            concerns=(["UI additions risk increasing cognitive load if not consolidated."] if touches_ui else []),
            recommendations=["Ensure the output answers what happened, why it matters, and what to check next."],
        ),
        AgentPerspective(
            role="Detection Engineer",
            focus="Detection accuracy, false positives/negatives, deduplication, explainability",
            assessment="Evaluates impact on signal-to-noise ratio and rule transparency.",
            concerns=(["Black-box scoring or heuristics without thresholds hurt explainability."] if adds_ml else []),
            recommendations=["Preserve deterministic thresholds and attach matched event counts + rationale."],
        ),
        AgentPerspective(
            role="Threat Hunter",
            focus="Attack progression, adversary behavior, MITRE ATT&CK coverage, hypotheses",
            assessment="Evaluates whether lateral movement, persistence, and privilege escalation are surfaced.",
            concerns=(["Avoid presenting inferred MITRE mappings as confirmed proof."] if touches_evidence else []),
            recommendations=["Keep OBSERVED vs. INFERRED vs. HYPOTHESIS boundaries explicit."],
        ),
        AgentPerspective(
            role="Digital Forensics and Evidence Specialist",
            focus="Evidence integrity, provenance, traceability, observed vs. inferred",
            assessment="Verifies that every claim traces back to source file, line number, and raw log.",
            concerns=(["Never fabricate missing timeline steps or claim legal chain of custody from SHA-256 alone."]),
            recommendations=["Attach immutable EvidenceRef pointers to every narrative step."],
        ),
        AgentPerspective(
            role="Software Architect",
            focus="Modularity, coupling, scalability, memory bounds, backward compatibility",
            assessment="Checks alignment with AnalysisResult canonical contract and SpillableEventBuffer.",
            concerns=(["Duplicating existing scoring or UI modules increases technical debt."] if duplicates_existing else []),
            recommendations=["Reuse core/models.py and keep presentation separate from pipeline logic."],
        ),
        AgentPerspective(
            role="UX/UI Designer",
            focus="Visual hierarchy, information architecture, readability, accessibility",
            assessment="Checks dark-theme contrast, table density, and keyboard/screen-reader support.",
            concerns=(["Avoid decorative charts or extra sidebar tabs without analytical value."] if touches_ui else []),
            recommendations=["Use expandable details panels and textContent-only DOM updates."],
        ),
        AgentPerspective(
            role="Security Reviewer",
            focus="Input validation, upload bounds, local server exposure, XSS/injection, report safety",
            assessment="Audits attack surface changes in the CLI, library entry points and report writers.",
            concerns=(["External network calls violate CLUESTREAM's offline-first security posture."] if needs_net else [])
                     + (["Ensure strict escaping/CSP and owner-only file permissions (0600)."] if touches_auth else []),
            recommendations=["Keep execution 100% offline with bounded memory and no innerHTML."],
        ),
        AgentPerspective(
            role="Product Strategist",
            focus="Analyst value, differentiation, complexity vs. benefit, long-term direction",
            assessment="Evaluates whether the feature advances CLUESTREAM's core narrative mission.",
            concerns=(["High maintenance cost if third-party runtime dependencies are introduced."] if (needs_net or adds_ml) else []),
            recommendations=["Prioritize high-signal analyst workflows over novelty."],
        ),
        AgentPerspective(
            role="Devil's Advocate",
            focus="Challenge necessity, duplication, edge cases, and failure modes",
            assessment="Challenges whether a simpler deterministic solution exists.",
            concerns=[
                "What happens when logs are incomplete, malformed, or have conflicting timestamps?",
                "Could this duplicate existing pipeline stages or create misleading confidence?",
            ] + (["External/AI dependencies break offline guarantees and determinism."] if (needs_net or adds_ml) else []),
            recommendations=["Require explicit UNKNOWN/gap reporting when telemetry is incomplete."],
        ),
        AgentPerspective(
            role="Proposal Defender",
            focus="Strongest case in favor, practical benefits, feasibility, mitigations",
            assessment="Argues how the proposal strengthens incident understanding when properly scoped.",
            concerns=[],
            recommendations=[
                "Implement incrementally on top of AnalysisResult without breaking legacy consumers.",
                "Validate with deterministic unit and scenario tests.",
            ],
        ),
    ]

    # Independent Judge synthesis
    if needs_net or adds_ml:
        verdict = "REJECT"
        complexity = "High"
        required_mods = [
            "Remove external network/LLM runtime dependencies to preserve offline-first determinism.",
            "Replace with deterministic, rule- and evidence-backed heuristics.",
        ]
        justification = (
            "Rejected as proposed because external network calls or non-deterministic AI models "
            "violate CLUESTREAM's offline-first, deterministic, and evidence-traceable guarantees. "
            "Replace with an offline deterministic rule/narrative module."
        )
    elif duplicates_existing:
        verdict = "DEFER"
        complexity = "Medium"
        required_mods = [
            "Consolidate into existing canonical modules instead of adding parallel scoring/UI surfaces.",
        ]
        justification = (
            "Deferred: overlapping functionality already exists. Consolidate and simplify the existing "
            "module before introducing new surfaces."
        )
    elif touches_auth or touches_evidence or touches_ui:
        verdict = "APPROVE WITH MODIFICATIONS"
        complexity = "Medium"
        required_mods = [
            "Preserve full evidence traceability and OBSERVED/INFERRED/HYPOTHESIS/UNKNOWN distinction.",
            "Maintain backward compatibility with existing JSON schema and legacy tests.",
            "Enforce bounded memory, textContent-safe DOM rendering, and offline determinism.",
        ]
        justification = (
            "Approved with modifications: directly improves analyst investigation clarity while "
            "requiring strict epistemic boundaries and backward-compatible integration."
        )
    else:
        verdict = "APPROVE"
        complexity = "Low"
        required_mods = ["Add targeted unit and regression tests before release."]
        justification = "Approved: low complexity, offline-safe, and aligned with analyst workflow goals."

    judge = {
        "role": "Independent Judge",
        "problem_being_solved": description or title,
        "arguments_in_favor": [
            "Improves analyst understanding and incident investigation clarity.",
            "Feasible within existing offline Python/JS architecture.",
        ],
        "arguments_against": [c for p in perspectives for c in p.concerns][:6],
        "technical_feasibility": "High (pure offline Python/JS)" if not (needs_net or adds_ml) else "Low under offline-first constraints",
        "expected_analyst_benefit": "High" if touches_evidence else "Medium",
        "implementation_complexity": complexity,
        "dependencies": modules or ["cluestream.pipeline", "cluestream.core.models"],
        "risks": ["Potential false-positive correlation if timestamps or identities are incomplete."],
        "required_modifications": required_mods,
        "verdict": verdict,
        "final_verdict_and_justification": justification,
    }

    return {
        "proposal": {"title": title, "description": description, "affected_modules": modules},
        "perspectives": [p.to_dict() for p in perspectives],
        "judge": judge,
    }


def generate_proactive_proposals(result_dict: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Proactively identify high-value improvements based on architecture and optional scan telemetry."""
    proposals = [
        {
            "id": "PROP-01",
            "title": "Missing Log Source Identification",
            "priority": "High",
            "problem": "Analysts may assume no lateral movement or execution occurred when endpoint/EDR logs were never provided.",
            "why_insufficient": "Ingestion stats count parsed files but do not highlight absent telemetry categories (e.g., Auth present, Process/Network absent).",
            "recommendation": "Compare ingested norm.event_category coverage against expected attack-stage telemetry and surface explicit coverage gaps.",
        },
        {
            "id": "PROP-02",
            "title": "Detection Tuning Recommendations",
            "priority": "Medium",
            "problem": "High-volume noisy rules (e.g., repeated INFO/LOW alerts from scanners) obscure high-signal incidents.",
            "why_insufficient": "Suppression allowlists exist in config.yaml, but CLUESTREAM does not suggest candidate allowlist entries from observed high-frequency benign patterns.",
            "recommendation": "Analyze dedup occurrence_count and suppression_metrics to propose concrete config.yaml suppression candidates.",
        },
        {
            "id": "PROP-03",
            "title": "Analyst Shift-Handover Summary",
            "priority": "High",
            "problem": "SOC shift handovers require a concise brief of open P1/P2 incidents, verified evidence, and unresolved gaps.",
            "why_insufficient": "Full TXT/HTML reports are detailed dossiers rather than a 1-page handover brief.",
            "recommendation": "Generate a compact handover block from cognitive_investigation.stories and triage.items.",
        },
    ]
    if result_dict:
        ing = result_dict.get("ingestion") or {}
        if int(ing.get("malformed_events") or 0) > 0:
            proposals.append({
                "id": "PROP-OBS-01",
                "title": "Malformed Log Recovery Review",
                "priority": "High",
                "problem": f"{ing.get('malformed_events')} malformed event(s) were skipped in this run.",
                "why_insufficient": "Skipped lines may contain attack indicators in non-standard formats.",
                "recommendation": "Inspect sample malformed lines and add custom parser or Sigma field mapping.",
            })
    return proposals
