"""PHANTOM deterministic policy, scope matching, and approval queue package."""
from .api import make_router
from .approvals import ApprovalQueue, compute_binding_hash
from .args import ArgumentBuilder
from .engine import PolicyEngine, build_policy_engine
from .scope import ScopeLoader, TargetMatcher, extract_target_token

__all__ = [
    "ApprovalQueue",
    "ArgumentBuilder",
    "PolicyEngine",
    "ScopeLoader",
    "TargetMatcher",
    "build_policy_engine",
    "compute_binding_hash",
    "extract_target_token",
    "make_router",
]
