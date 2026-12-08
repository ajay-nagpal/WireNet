from modules.pcap_reader import (
    read_pcap,
    display_capture_info
)

from modules.network_statistics import (
    get_network_statistics,
    display_network_statistics
)

def main():

    pcap_file = "captures/network.pcap"

    try:

        # Step 1: Read PCAP file
        packets = read_pcap(pcap_file)
        display_capture_info(packets)

        # Step 2: Calculate network statistics
        stats = get_network_statistics(packets)
        display_network_statistics(stats)

    except FileNotFoundError as error:
        print(f"[ERROR] {error}")

    except ValueError as error:
        print(f"[ERROR] {error}")

    except Exception as error:
        print(f"[ERROR] Failed to read PCAP: {error}")


if __name__ == "__main__":
    main()
