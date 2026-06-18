# Network Packet Analyzer

## Project Overview

Network Packet Analyzer is a Python Tkinter desktop application built for the Prodigy Infotech cybersecurity internship. It captures and analyzes IPv4 network packets in real time using Scapy and presents them in a clean, professional dark-themed interface. The project is intentionally educational and includes an ethical-use disclaimer plus an acknowledgment dialog before capture begins.

The application provides two operating modes. Version 1 focuses on the core internship requirements and displays a compact packet table. Version 2 expands the interface with packet timestamps, port details, payload previews, live statistics, search, filter controls, and CSV export.

## Features

- Professional dark cybersecurity-themed Tkinter UI
- Ethical-use disclaimer on startup
- Acknowledgment dialog before capture begins
- Real-time packet capture with thread-safe GUI updates
- IPv4, TCP, UDP, and ICMP packet analysis
- Two dynamic operating modes without restarting the app
- Version 1 basic packet table
- Version 2 advanced packet details panel
- Live statistics dashboard in Version 2
- Search and filter by Source IP, Destination IP, or Protocol
- Safe payload preview handling for binary data
- CSV export with automatic `exports/` folder creation
- Friendly error handling for common Windows capture issues

## Technologies Used

- Python 3.10+
- Tkinter
- Scapy
- CSV module
- Python threading

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or newer
- Administrator privileges for live packet capture
- Npcap installed on the system
- Scapy installed from `requirements.txt`

## Installation Steps

1. Clone or download the repository.
2. Open a terminal in the project folder.
3. Install the dependencies:

```bash
pip install -r requirements.txt
```

4. Install Npcap if it is not already available on your system.
5. Run the application as an administrator when capturing live packets.

## How To Run

```bash
python packet_analyzer.py
```

## Version 1 Features

Version 1 is the basic analyzer mode. It displays only the internship-essential fields:

- Packet Number
- Source IP Address
- Destination IP Address
- Protocol
- Packet Length

This mode hides the timestamp, source port, destination port, payload preview, search controls, and advanced statistics.

## Version 2 Features

Version 2 is the advanced analyzer mode. It includes:

- Packet Number
- Timestamp
- Source IP
- Destination IP
- Protocol
- Packet Length
- Source Port
- Destination Port
- Payload Preview
- Search and filter controls
- Live statistics panel

Selecting a packet shows the full detail view for that packet inside the application.

## CSV Export Feature

Captured packets can be exported to CSV from either mode. The export includes:

- Packet Number
- Timestamp
- Source IP
- Destination IP
- Protocol
- Length
- Source Port
- Destination Port

Exports are written to the `exports/` folder automatically if it does not already exist.

## Ethical Considerations

This project is designed for educational and authorized monitoring only. It does not bypass system security, and it should only be used on devices and networks you own or have explicit permission to analyze.

## Screenshots

Add your screenshots to the `screenshots/` folder and reference them here.

### Application Dashboard

![Network Packet Analyzer Dashboard](screenshots/sample_dashboard.png)

### Version 1 Basic Analyzer

![Version 1 Basic Analyzer](screenshots/version1_basic.png)

### Version 2 Advanced Analyzer

![Version 2 Advanced Analyzer](screenshots/version2_advanced.png)

## Future Improvements

- Add protocol-specific decoding for additional packet layers
- Add packet pause and resume controls
- Add color-coded protocol badges in the table
- Add packet timeline charts and traffic trends
- Add per-host summaries and top talker analysis

## Internship Information

- Prodigy Infotech Cyber Security Internship
- Task-05: Network Packet Analyzer
- Repository: PRODIGY_CS_05

## Author Information

- Name: Sai Srikaran
- GitHub: https://github.com/Scubek06/PRODIGY_CS_05
