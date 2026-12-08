
from collections import Counter
from datetime import datetime
from statistics import mean

from scapy.layers.l2 import Ether, ARP

from scapy.layers.inet import IP, TCP, UDP, ICMP

from scapy.layers.inet6 import IPv6

def get_network_statistics(packets):
    """
    Calculate general network statistics from captured packets.

    Args: PacketList

    Returns:
        dict: Network statistics.
    """

    if not packets:
        raise ValueError("No packets available for analysis.")

    # Packet count
    total_packets = len(packets)

    # Extract packet timestamps
    timestamps = [
        float(packet.time)
        for packet in packets
    ]

    start_time = min(timestamps)
    end_time = max(timestamps)

    duration = end_time - start_time

    # Extract packet sizes
    packet_sizes = [
        len(packet)
        for packet in packets
    ]

    total_bytes = sum(packet_sizes)

    average_size = mean(packet_sizes)

    # Protocol distribution
    protocols = Counter()

    for packet in packets:

        if ARP in packet:
            protocols["ARP"] += 1

        elif IP in packet:

            if TCP in packet:
                protocols["TCP"] += 1

            elif UDP in packet:
                protocols["UDP"] += 1

            elif ICMP in packet:
                protocols["ICMP"] += 1

            else:
                protocols["Other IPv4"] += 1

        elif IPv6 in packet:
            protocols["IPv6"] += 1

        elif Ether in packet:
            protocols["Other Ethernet"] += 1

        else:
            protocols["Other"] += 1

    # Calculate network throughput
    packets_per_second = (
        total_packets / duration
        if duration > 0 else 0
    )

    bytes_per_second = (
        total_bytes / duration
        if duration > 0 else 0
    )

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "start_time": datetime.fromtimestamp(start_time),
        "end_time": datetime.fromtimestamp(end_time),
        "duration_seconds": duration,
        "average_packet_size": average_size,
        "minimum_packet_size": min(packet_sizes),
        "maximum_packet_size": max(packet_sizes),
        "protocol_distribution": protocols,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second
    }

"""
    Display calculated network statistics.
"""
def display_network_statistics(stats):
    
    print("\n NETWORK STATISTICS\n")

    print(f"Total packets       : {stats['total_packets']}")
    print(f"Total bytes         : {stats['total_bytes']}")

    print(f"Start time          : {stats['start_time']}")
    print(f"End time            : {stats['end_time']}")

    print(
        f"Duration            : "
        f"{stats['duration_seconds']:.2f} seconds"
    )

    print(
        f"Average packet size : "
        f"{stats['average_packet_size']:.2f} bytes"
    )

    print(
        f"Minimum packet size : "
        f"{stats['minimum_packet_size']} bytes"
    )

    print(
        f"Maximum packet size : "
        f"{stats['maximum_packet_size']} bytes"
    )

    print(
        f"Packets per second  : "
        f"{stats['packets_per_second']:.2f}"
    )

    print(
        f"Bytes per second    : "
        f"{stats['bytes_per_second']:.2f}"
    )

    print("\nProtocol Distribution:")

    for protocol, count in stats["protocol_distribution"].most_common():

        percentage = (
            count / stats["total_packets"]
        ) * 100

        print(
            f"{protocol:<20}: "
            f"{count:>8} ({percentage:.2f}%)"
        )
