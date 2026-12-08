
from scapy.all import rdpcap
from pathlib import Path

"""
    Read packets from a PCAP file.

    Args:
        file_path (str): Path to the capture file.

    Returns:
        PacketList.
"""
def read_pcap(file_path):

    path = Path(file_path)

    # Check whether the file exists
    if not path.exists():
        raise FileNotFoundError(
            f"PCAP file not found: {file_path}"
        )

    # Check whether the path points to a file
    if not path.is_file():
        raise ValueError(
            f"Invalid file path: {file_path}"
        )

    # Read captured packets
    packets = rdpcap(str(path))

    if len(packets) == 0:
        raise ValueError("The PCAP file contains no packets.")

    return packets

"""
    Display basic information about the capture.
"""
def display_capture_info(packets):
    
    print(f"Total packets: {len(packets)}")

    print("First packet:")
    print(packets[0].summary())

    print("Last packet:")
    print(packets[-1].summary())
