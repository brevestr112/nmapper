import nmapper

SAMPLE = """
Host: 192.168.56.101 (win10-lab)	Status: Up
Host: 192.168.56.101 (win10-lab)	Ports: 135/open/tcp//msrpc///, 139/open/tcp//netbios-ssn///, 445/open/tcp//microsoft-ds///	Ignored State: closed (997)
"""


def test_parse_basic():
    hosts = nmapper.parse_greppable(SAMPLE)
    assert "192.168.56.101" in hosts
    ports = hosts["192.168.56.101"]
    assert [p["port"] for p in ports] == [135, 139, 445]
    assert ports[2]["service"] == "microsoft-ds"