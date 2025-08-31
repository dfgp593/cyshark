from src.lib.extract import (
    get_ip,
    attack_marker_extract,
    tcp_syn_count_extract,
    tcp_ack_ratio_extract,
    tcp_interarrival_time_avg_extract,
    src_ip_connection_count_extract,
    unique_dst_ports_extract,
    unique_dst_ips_extract,
    socket_dest_data_volume_extract,
    tcp_reset_count_extract,
    rej_rst_error_rate_extract,
)
from scapy.all import IP, TCP, UDP, Raw
from scapy.layers.inet6 import IPv6


def test_extract_ip():
    from ipaddress import ip_address

    sample_pack_ipv4 = IP(src="192.168.1.1", dst="192.168.1.1") / TCP(dport=9999)
    sample_pack_ipv6 = IPv6(src="::1", dst="::1") / TCP(dport=9999)

    src_ipv4 = get_ip(sample_pack_ipv4, "src")
    dst_ipv4 = get_ip(sample_pack_ipv4, "dst")
    src_ipv6 = get_ip(sample_pack_ipv6, "src")
    dst_ipv6 = get_ip(sample_pack_ipv6, "dst")

    assert ip_address(src_ipv4)
    assert ip_address(dst_ipv4)
    assert ip_address(src_ipv6)
    assert ip_address(dst_ipv6)


def test_attack_marker_extract():
    ipv6_layer = IPv6(dst="::1")
    ipv4_layer = IP(dst="192.168.1.1", tos=0x10)
    start_marker_packet = TCP(dport=9999, flags="E", seq=0x4D41524B)
    end_marker_packet = TCP(dport=9999, flags="E", seq=0x454E444D)

    sample_start_pack_ipv4 = ipv4_layer / start_marker_packet
    sample_end_pack_ipv4 = ipv4_layer / end_marker_packet
    sample_start_pack_ipv6 = ipv6_layer / start_marker_packet
    sample_end_pack_ipv6 = ipv6_layer / end_marker_packet

    assert attack_marker_extract(sample_start_pack_ipv4) == {
        "dport": 9999,
        "marker_value": 0x4D41524B,
    }
    assert attack_marker_extract(sample_end_pack_ipv4) == {
        "dport": 9999,
        "marker_value": 0x454E444D,
    }
    assert attack_marker_extract(sample_start_pack_ipv6) == {
        "dport": 9999,
        "marker_value": 0x4D41524B,
    }
    assert attack_marker_extract(sample_end_pack_ipv6) == {
        "dport": 9999,
        "marker_value": 0x454E444D,
    }


def test_tcp_syn_count_extract():
    traffic_metrics_test = {"tcp_syn_count": []}
    ip_layer = IP(dst="192.168.1.1")
    tcp_layer_set = TCP(dport=80, flags="S")
    tcp_layer_nset = TCP(dport=80, flags="")
    packet_set = ip_layer / tcp_layer_set
    packet_nset = ip_layer / tcp_layer_nset

    assert tcp_syn_count_extract(packet_set, traffic_metrics_test)
    assert tcp_syn_count_extract(packet_nset, traffic_metrics_test) is None


def test_tcp_ack_ratio_extract():
    traffic_metrics_test = {"tcp_ack_ratio": []}
    ip_layer = IP(dst="192.168.1.1")
    tcp_layer_syn = TCP(dport=80, flags="S")
    tcp_layer_ack = TCP(dport=80, flags="A")
    tcp_layer_syn_ack = TCP(dport=80, flags="SA")
    tcp_layer_nset = TCP(dport=80, flags="")
    packet_syn = ip_layer / tcp_layer_syn
    packet_ack = ip_layer / tcp_layer_ack
    packet_syn_ack = ip_layer / tcp_layer_syn_ack
    packet_nset = ip_layer / tcp_layer_nset

    assert tcp_ack_ratio_extract(packet_syn, traffic_metrics_test) == 1
    assert tcp_ack_ratio_extract(packet_ack, traffic_metrics_test) == 2
    assert tcp_ack_ratio_extract(packet_syn_ack, traffic_metrics_test) == 0
    assert tcp_ack_ratio_extract(packet_nset, traffic_metrics_test) == 3


def test_tcp_interarrival_time_avg_extract():
    traffic_metrics_test = {"tcp_interarrival_time_avg": []}
    sample_packet = IP(dst="192.168.1.1") / TCP(dport=80)

    assert isinstance(
        tcp_interarrival_time_avg_extract(sample_packet, traffic_metrics_test), float
    )


def test_src_ip_connection_count_extract():
    traffic_metrics_test = {"src_ip_connection_count": []}
    ip_layer = IP(src="192.168.1.1")
    tcp_layer_set = TCP(dport=80, flags="S")
    tcp_layer_nset = TCP(dport=80, flags="")
    packet_set = ip_layer / tcp_layer_set
    packet_nset = ip_layer / tcp_layer_nset

    assert (
        src_ip_connection_count_extract(packet_set, traffic_metrics_test)
        == ip_layer.src
    )
    assert src_ip_connection_count_extract(packet_nset, traffic_metrics_test) is None


def test_unique_dst_ports_extract():
    traffic_metrics_test = {"unique_dst_ports": []}
    ip_layer = IP(src="192.168.1.1")
    tcp_layer = TCP(dport=80)
    udp_layer = UDP(dport=80)
    packet_tcp = ip_layer / tcp_layer
    packet_udp = ip_layer / udp_layer

    assert unique_dst_ports_extract(packet_tcp, traffic_metrics_test) == (
        ip_layer.src,
        tcp_layer.dport,
    )
    assert unique_dst_ports_extract(packet_udp, traffic_metrics_test) == (
        ip_layer.src,
        udp_layer.dport,
    )
    assert unique_dst_ports_extract(ip_layer, traffic_metrics_test) is None


def test_unique_dst_ips_extract():
    traffic_metrics_test = {"unique_dst_ips": []}
    ip_layer = IP(src="192.168.1.1", dst="192.168.1.2")
    tcp_layer = TCP(dport=80)
    sample_packet = ip_layer / tcp_layer

    assert unique_dst_ips_extract(sample_packet, traffic_metrics_test) == (
        ip_layer.src,
        ip_layer.dst,
    )


def test_socket_dest_data_volume_extract():
    traffic_metrics_test = {"socket_dest_data_volume": []}
    ip_layer = IP(dst="192.168.1.1")
    tcp_layer = TCP(dport=80)
    udp_layer = UDP(dport=80)
    data_layer = Raw(load=b"GET")
    packet_tcp_sraw = ip_layer / tcp_layer
    packet_udp_sraw = ip_layer / udp_layer
    packet_tcp = packet_tcp_sraw / data_layer
    packet_udp = packet_udp_sraw / data_layer

    assert (
        socket_dest_data_volume_extract(packet_tcp_sraw, traffic_metrics_test) is None
    )
    assert (
        socket_dest_data_volume_extract(packet_udp_sraw, traffic_metrics_test) is None
    )
    assert socket_dest_data_volume_extract(packet_tcp, traffic_metrics_test) == (
        ip_layer.dst,
        tcp_layer.dport,
        len(data_layer),
    )
    assert socket_dest_data_volume_extract(packet_udp, traffic_metrics_test) == (
        ip_layer.dst,
        tcp_layer.dport,
        len(data_layer),
    )
    assert socket_dest_data_volume_extract(ip_layer, traffic_metrics_test) is None


def test_tcp_reset_count_extract():
    traffic_metrics_test = {"tcp_reset_count": []}
    ip_layer = IP(dst="192.168.1.1")
    tcp_layer_set = TCP(dport=80, flags="R")
    tcp_layer_nset = TCP(dport=80, flags="")
    packet_set = ip_layer / tcp_layer_set
    packet_nset = ip_layer / tcp_layer_nset

    assert tcp_reset_count_extract(packet_set, traffic_metrics_test)
    assert tcp_reset_count_extract(packet_nset, traffic_metrics_test) is None


def test_rej_rst_error_rate_extract():
    traffic_metrics_test = {"rej_rst_error_rate": []}
    ip_layer = IP(dst="192.168.1.1")
    tcp_layer_syn = TCP(dport=80, flags="S")
    tcp_layer_rst = TCP(dport=80, flags="R")
    tcp_layer_rej = TCP(dport=80, reserved=1)
    tcp_layer_nset = TCP(dport=80, flags="")
    packet_syn = ip_layer / tcp_layer_syn
    packet_rst = ip_layer / tcp_layer_rst
    packet_rej = ip_layer / tcp_layer_rej
    packet_nset = ip_layer / tcp_layer_nset

    assert rej_rst_error_rate_extract(packet_syn, traffic_metrics_test) == False
    assert rej_rst_error_rate_extract(packet_rst, traffic_metrics_test) == True
    assert rej_rst_error_rate_extract(packet_rej, traffic_metrics_test) == True
    assert rej_rst_error_rate_extract(packet_nset, traffic_metrics_test) is None
