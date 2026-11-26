import shutil

from phantom.registry import ToolRegistry


def test_live_discovery_matches_system_path():
    reg = ToolRegistry()
    reg.refresh(run_verify=True)
    for sp in reg.all_specs():
        which_path = shutil.which(sp.binary)
        st = reg.status(sp.name)
        assert st.installed == (which_path is not None)
        if not st.installed:
            assert st.version is None and st.verified is False
