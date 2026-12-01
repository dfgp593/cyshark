import pytest
from scapy.all import IP, TCP, UDP, Raw
from scapy.layers.inet6 import IPv6

from lib import extract


@pytest.mark.parametrize(
    ("ip_layer", "source", "destination"),
    [
        (IP, "192.0.2.1", "192.0.2.2"),
        (IPv6, "2001:db8::1", "2001:db8::2"),
    ],
)
def test_extract_ip(ip_layer, source, destination):
    packet = ip_layer(src=source, dst=destination) / TCP(dport=9999)

    actual_source = extract.get_ip(packet, "src")
    actual_destination = extract.get_ip(packet, "dst")

    assert actual_source == source
    assert actual_destination == destination


@pytest.mark.parametrize(
    ("ip_layer", "destination"),
    [(IP, "192.0.2.1"), (IPv6, "2001:db8::1")],
)
def test_extract_attack_markers(ip_layer, destination, monkeypatch):
    monkeypatch.setattr(extract, "attack_intervals", [])
    network_layer = ip_layer(dst=destination)
    start_marker = network_layer / TCP(dport=9999, flags="E", seq=0x4D41524B)
    end_marker = network_layer / TCP(dport=9999, flags="E", seq=0x454E444D)

    start = extract.attack_marker_extract(start_marker)
    end = extract.attack_marker_extract(end_marker)

    assert start == {
        "dport": 9999,
        "marker_value": 0x4D41524B,
    }
    assert end == {
        "dport": 9999,
        "marker_value": 0x454E444D,
    }


@pytest.mark.parametrize(("flags", "expected"), [("S", True), ("", None)])
def test_extract_tcp_syn_count(flags, expected):
    traffic_metrics = {"tcp_syn_count": []}
    packet = IP(dst="192.0.2.1") / TCP(dport=80, flags=flags)

    result = extract.tcp_syn_count_extract(packet, traffic_metrics)

    assert result is expected


@pytest.mark.parametrize(
    ("flags", "expected"),
    [("S", 1), ("A", 2), ("SA", 0), ("", 3)],
)
def test_extract_tcp_ack_ratio(flags, expected):
    traffic_metrics = {"tcp_ack_ratio": []}
    packet = IP(dst="192.0.2.1") / TCP(dport=80, flags=flags)

    result = extract.tcp_ack_ratio_extract(packet, traffic_metrics)

    assert result == expected


def test_extract_tcp_interarrival_time_avg():
    traffic_metrics = {"tcp_interarrival_time_avg": []}
    packet = IP(dst="192.0.2.1") / TCP(dport=80)
    packet.time = 123.5

    result = extract.tcp_interarrival_time_avg_extract(packet, traffic_metrics)

    assert result == 123.5


@pytest.mark.parametrize(
    ("flags", "expected"),
    [("S", "192.0.2.1"), ("", None)],
)
def test_extract_src_ip_connection_count(flags, expected):
    traffic_metrics = {"src_ip_connection_count": []}
    packet = IP(src="192.0.2.1") / TCP(dport=80, flags=flags)

    result = extract.src_ip_connection_count_extract(packet, traffic_metrics)

    assert result == expected


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        (IP(src="192.0.2.1") / TCP(dport=80), ("192.0.2.1", 80)),
        (IP(src="192.0.2.1") / UDP(dport=53), ("192.0.2.1", 53)),
        (IP(src="192.0.2.1"), None),
    ],
    ids=("tcp", "udp", "ip_only"),
)
def test_extract_unique_dst_ports(packet, expected):
    traffic_metrics = {"unique_dst_ports": []}

    result = extract.unique_dst_ports_extract(packet, traffic_metrics)

    assert result == expected


def test_extract_unique_dst_ips():
    traffic_metrics = {"unique_dst_ips": []}
    packet = IP(src="192.0.2.1", dst="192.0.2.2") / TCP(dport=80)

    result = extract.unique_dst_ips_extract(packet, traffic_metrics)

    assert result == ("192.0.2.1", "192.0.2.2")


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        (IP(dst="192.0.2.1") / TCP(dport=80), None),
        (IP(dst="192.0.2.1") / UDP(dport=53), None),
        (
            IP(dst="192.0.2.1") / TCP(dport=80) / Raw(load=b"GET"),
            ("192.0.2.1", 80, 3),
        ),
        (
            IP(dst="192.0.2.1") / UDP(dport=53) / Raw(load=b"GET"),
            ("192.0.2.1", 53, 3),
        ),
        (IP(dst="192.0.2.1"), None),
    ],
    ids=("tcp_without_data", "udp_without_data", "tcp", "udp", "ip_only"),
)
def test_extract_socket_dest_data_volume(packet, expected):
    traffic_metrics = {"socket_dest_data_volume": []}

    result = extract.socket_dest_data_volume_extract(packet, traffic_metrics)

    assert result == expected


@pytest.mark.parametrize(("flags", "expected"), [("R", True), ("", None)])
def test_extract_tcp_reset_count(flags, expected):
    traffic_metrics = {"tcp_reset_count": []}
    packet = IP(dst="192.0.2.1") / TCP(dport=80, flags=flags)

    result = extract.tcp_reset_count_extract(packet, traffic_metrics)

    assert result is expected


@pytest.mark.parametrize(
    ("flags", "reserved", "expected"),
    [("S", 0, False), ("R", 0, True), ("", 1, True), ("", 0, None)],
)
def test_extract_rej_rst_error_rate(flags, reserved, expected):
    traffic_metrics = {"rej_rst_error_rate": []}
    transport = TCP(dport=80, flags=flags, reserved=reserved)
    packet = IP(dst="192.0.2.1") / transport

    result = extract.rej_rst_error_rate_extract(packet, traffic_metrics)

    assert result is expected
