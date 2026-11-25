"""Tool Intelligence contract: how a tool is described, validated and turned into an argv.

A ToolSpec is *data* (YAML catalog). The policy engine builds argv from it; the LLM never supplies
raw argv or shell strings, only argument *values* keyed by ArgSpec names.
"""
from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from .types import RiskClass, StrEnum


class ArgType(StrEnum):
    STRING = "string"  # constrained by `pattern` (default: safe charset, no leading '-')
    INT = "int"
    ENUM = "enum"
    HOST = "host"  # hostname or IP literal
    CIDR = "cidr"
    PORT = "port"
    PORTSPEC = "portspec"  # "22,80,8000-8100"
    URL = "url"
    PATH_READ = "path_read"  # must resolve inside profile.allow_read roots
    PATH_WRITE = "path_write"  # must resolve inside profile.allow_write roots
    BOOL = "bool"  # emits `flag` only when true


class ArgSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: ArgType
    required: bool = False
    flag: str | None = None  # e.g. "-p"; None + positional=True => positional argument
    positional: bool = False
    joiner: str | None = None  # None => flag and value are separate argv items; "=" => "--flag=value"
    choices: list[str] = Field(default_factory=list)
    pattern: str | None = None  # full-match regex for STRING
    min: int | None = None
    max: int | None = None
    default: Any = None
    repeatable: bool = False
    is_target: bool = False  # value designates what is acted upon => scope-checked
    description: str = ""


class RiskRule(BaseModel):
    """Raise effective risk when an argument has a given value (e.g. nmap --script=exploit)."""

    model_config = ConfigDict(extra="forbid")

    arg: str
    value_pattern: str  # regex, re.search against str(value)
    risk: RiskClass
    reason: str = ""


class ExecProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_s: int = 300
    memory_mb: int = 1024
    cpu_s: int | None = None
    max_output_bytes: int = 1_000_000
    network: bool = True
    sandbox: str = "bwrap"  # bwrap | none (none only for GUI/launch-only tools)
    allow_read: list[str] = Field(default_factory=lambda: ["/usr", "/lib", "/lib64", "/etc/ssl", "/etc/resolv.conf"])
    allow_write: list[str] = Field(default_factory=list)  # relative to task workdir unless absolute
    needs_root: bool = False  # executed via privileged executor path only
    capabilities: list[str] = Field(default_factory=list)  # Linux caps granted e.g. ["net_raw"]


class VerifySpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    argv: list[str] = Field(default_factory=lambda: ["--version"])
    expect_regex: str | None = None  # applied to combined output
    version_regex: str | None = None  # group(1) = version string


class OutputSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: str = "text"  # text | xml | json | jsonl | csv
    parser: str | None = None  # name in phantom.registry.parsers
    schema_desc: str = ""  # human-readable description of the normalized output


class ToolSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    category: str  # recon | network | web | exploit-lab | reverse | forensics | osint | wireless | malware | util | research
    description: str
    binary: str  # executable name looked up on PATH (or absolute)
    package: str | None = None  # apt package providing it
    license: str = ""
    redistributable: bool | None = None  # None = unknown/unchecked
    capabilities: list[str] = Field(default_factory=list)
    args: list[ArgSpec] = Field(default_factory=list)
    fixed_args: list[str] = Field(default_factory=list)  # always prepended after binary
    arg_terminator: bool = False  # insert "--" before positionals (blocks option injection)
    risk: RiskClass = RiskClass.ACTIVE_SAFE
    risk_rules: list[RiskRule] = Field(default_factory=list)
    network: bool = True  # talks to targets over the network
    profile: ExecProfile = Field(default_factory=ExecProfile)
    output: OutputSpec = Field(default_factory=OutputSpec)
    verify: VerifySpec = Field(default_factory=VerifySpec)
    docs: str = ""
    docs_url: str = ""
    gui: bool = False  # launch-only desktop application; never executed by agents
    tags: list[str] = Field(default_factory=list)


class ToolStatus(BaseModel):
    name: str
    installed: bool
    path: str | None = None
    version: str | None = None
    verified: bool = False  # verification procedure executed and matched
    detail: str = ""
    checked_at: str | None = None


@runtime_checkable
class ToolCatalog(Protocol):
    def spec(self, name: str) -> ToolSpec | None: ...
    def all_specs(self) -> list[ToolSpec]: ...
    def status(self, name: str) -> ToolStatus: ...
    def resolve_path(self, name: str) -> str | None: ...
