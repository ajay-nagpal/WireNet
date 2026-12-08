
from modules.pcap_reader import (
    read_pcap,
    display_capture_info
)


def main():

    pcap_file = "captures/network.pcap"

    try:
        # Load PCAP file
        packets = read_pcap(pcap_file)

        # Display capture information
        display_capture_info(packets)

    except FileNotFoundError as error:

        print(f"[ERROR] {error}")

    except ValueError as error:

        print(f"[ERROR] {error}")

    except Exception as error:

        print(f"[ERROR] Failed to read PCAP: {error}")


if __name__ == "__main__":
    main()
