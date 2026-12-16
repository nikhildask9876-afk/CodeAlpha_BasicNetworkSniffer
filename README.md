# CodeAlpha Basic Network Sniffer

## Project Overview
This project is a basic network packet sniffer developed using Python and Scapy as part of the CodeAlpha Cyber Security Internship.

It captures and analyzes network packets from an authorized network interface and displays useful packet information.

## Features
- Captures live network packets.
- Identifies source and destination IP addresses.
- Detects protocols such as TCP, UDP, and ICMP.
- Displays packet size and timestamp.
- Shows a limited hexadecimal payload preview.
- Exports captured packet details to a CSV file.

## Technologies Used
- Python
- Scapy
- CSV module
- Npcap

## Requirements
- Python installed
- Scapy installed
- Npcap installed (Windows)
- Administrator privileges for packet capture where required

## How to Run
1. Open the project folder in VS Code.
2. Run the terminal as Administrator.
3. Install Scapy using:

   `python -m pip install scapy`

4. Run the program:

   `python network_sniffer.py`

5. Press `CTRL + C` to stop packet capture.
6. Open `captured_packets.csv` to view the exported results.

## Ethical Use
This tool should only be used on your own device or networks where you have explicit permission to capture traffic.

## Internship
CodeAlpha Cyber Security Internship