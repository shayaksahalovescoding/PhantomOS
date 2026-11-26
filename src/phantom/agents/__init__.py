"""PHANTOM specialized multi-agent suite (11 domain agents + BaseAgent + RuntimeAgentContext)."""
from __future__ import annotations

from .base import BaseAgent, RuntimeAgentContext, fence_untrusted, sanitize_value
from .exploit_lab import ExploitLabAgent
from .forensics import DigitalForensicsAgent
from .malware import MalwareAnalysisAgent
from .network import NetworkIntelligenceAgent
from .osint import OSINTAgent
from .recon import ReconnaissanceAgent
from .reporting_agent import ReportingAgent
from .research import ResearchAgent
from .reverse import ReverseEngineeringAgent
from .web import WebSecurityAgent
from .wireless import WirelessSecurityAgent

ALL_AGENT_CLASSES: tuple[type[BaseAgent], ...] = (
    ReconnaissanceAgent,
    NetworkIntelligenceAgent,
    WebSecurityAgent,
    ExploitLabAgent,
    DigitalForensicsAgent,
    OSINTAgent,
    ReverseEngineeringAgent,
    MalwareAnalysisAgent,
    WirelessSecurityAgent,
    ResearchAgent,
    ReportingAgent,
)


def build_default_agents() -> dict[str, BaseAgent]:
    """Instantiate all 11 specialized PHANTOM agents keyed by their canonical name."""
    agents = [cls() for cls in ALL_AGENT_CLASSES]
    return {a.name: a for a in agents}


__all__ = [
    "ALL_AGENT_CLASSES",
    "BaseAgent",
    "DigitalForensicsAgent",
    "ExploitLabAgent",
    "MalwareAnalysisAgent",
    "NetworkIntelligenceAgent",
    "OSINTAgent",
    "ReconnaissanceAgent",
    "ReportingAgent",
    "ResearchAgent",
    "ReverseEngineeringAgent",
    "RuntimeAgentContext",
    "WebSecurityAgent",
    "WirelessSecurityAgent",
    "build_default_agents",
    "fence_untrusted",
    "sanitize_value",
]
