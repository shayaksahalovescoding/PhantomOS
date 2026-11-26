"""PHANTOM Phase 10 Workbench Backend package."""
from .api import WorkbenchService, build_workbench, make_router
from .forensics import ForensicsService, inspect_magic_and_headers, parse_sleuthkit_bodyfile
from .network import NetworkIntelService, parse_nmap_xml, parse_pcap_file
from .osint import OsintService, normalize_entity, refang
from .reverse import ReverseService, extract_strings_summary, inspect_elf, inspect_pe
from .terminal import TerminalService

__all__ = [
    "ForensicsService",
    "NetworkIntelService",
    "OsintService",
    "ReverseService",
    "TerminalService",
    "WorkbenchService",
    "build_workbench",
    "extract_strings_summary",
    "inspect_elf",
    "inspect_magic_and_headers",
    "inspect_pe",
    "make_router",
    "normalize_entity",
    "parse_nmap_xml",
    "parse_pcap_file",
    "parse_sleuthkit_bodyfile",
    "refang",
]
