import pytest

from lib import calculate, config


@pytest.mark.parametrize(
    ("metric", "samples", "expected"),
    [
        ("tcp_syn_count", [True, False, True], 2),
        ("tcp_ack_ratio", [0, 1, 2, 2], 1.5),
        ("tcp_ack_ratio", [2], 0.0),
        ("tcp_interarrival_time_avg", [1.0, 1.2, 1.6], 0.3),
        ("src_ip_packet_rate", ["192.0.2.1", "192.0.2.1", "192.0.2.2"], 0.75),
        (
            "src_ip_connection_count",
            ["192.0.2.1", "192.0.2.1", "192.0.2.2"],
            1.5,
        ),
        (
            "unique_dst_ports",
            [("192.0.2.1", 80), ("192.0.2.1", 80), ("192.0.2.1", 443)],
            '{"192.0.2.1"/2}',
        ),
        (
            "unique_dst_ips",
            [
                ("192.0.2.1", "192.0.2.2"),
                ("192.0.2.1", "192.0.2.2"),
                ("192.0.2.1", "192.0.2.3"),
            ],
            '{"192.0.2.1"/2}',
        ),
        (
            "socket_dest_data_volume",
            [("192.0.2.1", 443, 40), ("192.0.2.1", 443, 60)],
            '{"192.0.2.1/443"/100}',
        ),
        ("tcp_reset_count", [False, True, True], 2),
        ("rej_rst_error_rate", [True, False, False], 0.5),
        ("rej_rst_error_rate", [True], 0.0),
    ],
)
def test_calculate_window_metric(metric, samples, expected, monkeypatch):
    monkeypatch.setitem(config.CONFIG, "sniff_window_seconds", 2)
    traffic_metrics = {metric: samples}

    result = calculate.CALCULATION_FUNCTIONS[metric](traffic_metrics)

    assert result == expected


@pytest.mark.parametrize("metric", calculate.CALCULATION_FUNCTIONS)
def test_calculate_empty_window_metric(metric):
    traffic_metrics = {metric: []}

    result = calculate.CALCULATION_FUNCTIONS[metric](traffic_metrics)

    assert result == 0
