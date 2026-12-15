from wirequarry.analyzer import BaseAnalyzer, discover, plugins


def test_discovers_local_analyzer(tmp_path, monkeypatch):
    (tmp_path / "fixture_plugin.py").write_text("""
from wirequarry.analyzer import BaseAnalyzer
class LocalAnalyzer(BaseAnalyzer):
    def on_packet(self, pkt):
        return pkt
""")
    monkeypatch.setattr(plugins, "__path__", [str(tmp_path)])
    found, = list(discover())
    assert isinstance(found, BaseAnalyzer)
    assert found.on_packet("captured") == "captured"
