import pytest

from serverscout.inventory import InventoryError, load_inventory, target_key

SAMPLE = """
[defaults]
user = "deploy"
key = "~/.ssh/id_rsa"

[[hosts]]
host = "10.0.0.1"
groups = ["web"]

[[hosts]]
host = "10.0.0.2"
user = "root"
port = 2222
groups = ["db"]
"""


@pytest.fixture
def inv(tmp_path):
    def write(text=SAMPLE):
        path = tmp_path / "hosts.toml"
        path.write_text(text, encoding="utf-8")
        return path

    return write


def test_defaults_are_merged(inv):
    servers = load_inventory(inv())
    assert servers == [
        {"host": "10.0.0.1", "user": "deploy", "key": "~/.ssh/id_rsa"},
        {"host": "10.0.0.2", "user": "root", "key": "~/.ssh/id_rsa", "port": 2222},
    ]


def test_group_filter(inv):
    servers = load_inventory(inv(), group="db")
    assert [s["host"] for s in servers] == ["10.0.0.2"]


def test_unknown_group_is_an_error(inv):
    with pytest.raises(InventoryError, match="no hosts in group"):
        load_inventory(inv(), group="nope")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[[hosts]]\nport = 22\n", "without 'host'"),
        ('[[hosts]]\nhost = "a"\nbogus = 1\n', "unknown keys"),
        ('[[hosts]]\nhost = "a"\n[[hosts]]\nhost = "a"\n', "duplicate target"),
        ('[[hosts]]\nhost = "a"\nport = true\n', "invalid port"),
        ("[defaults]\nuser = 'x'\n", "no \\[\\[hosts\\]\\]"),
        ("[defaults]\nhost = 'x'\n[[hosts]]\nhost = 'a'\n", "unknown keys in \\[defaults\\]"),
        ("not toml [", "cannot read inventory"),
    ],
)
def test_invalid_inventory(inv, text, message):
    with pytest.raises(InventoryError, match=message):
        load_inventory(inv(text))


def test_same_host_different_ports(inv):
    text = '[[hosts]]\nhost = "a"\nport = 22\n[[hosts]]\nhost = "a"\nport = 2222\n'
    servers = load_inventory(inv(text))
    assert [(s["host"], s["port"]) for s in servers] == [("a", 22), ("a", 2222)]


def test_ipv6_target_key():
    assert target_key({"host": "::1", "port": 2222}) == "[::1]:2222"


def test_local_target_key():
    assert target_key({"local": True}) == "localhost"


def test_missing_file(tmp_path):
    with pytest.raises(InventoryError, match="cannot read inventory"):
        load_inventory(tmp_path / "missing.toml")
