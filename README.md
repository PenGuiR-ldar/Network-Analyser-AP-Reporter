# Network Analyser & Reporter
A Linux-based and Python wireless network analyser that enables one to find detailed information about nearby networks, including:

- Hidden Networks' SSID & BSSID
- Network Encryption(s)
- Broadcast Source Location & Estimated Distance
- Per-AP Details: SSID, BSSID, channel(s), signal range, beacon strength and trends
- Private/Random MAC vs Vendor Network Identification

Exports identified Networks and AP information into a local .csv file. Includes the ability to list Vendor and MAC Assignment from attached networks. Incorporates port scanning and logging of suspicious traits to enable a broader understanding of the networks around the device:

- Rogue AP / Evil-Twin Indicators (unknown-vendor APs, odd BSSIDs, and overall beacon trends)
- Multithreaded TCP port scanning

## Requirements & Tools
This system was created in **Python3**, on Raspberry Pi OS, but functions with other Linux distributions as long as the following are present:

- At least 1+ Wireless Adapter supporting monitor mode
- Any Python interpreter updated to python3+
- Python Packages: [requirements.txt](https://github.com/PenGuiR-ldar/Network-Analyser-AP-Reporter/blob/main/requirements.txt)


## Installation & First Steps
The following steps assume you have completed or fufilled the requirements found in the Requirements & Tools Section:


1. Install the required Python Packages:

```
pip install -r requirements.txt
```
2. Verify the presence of 1+ Wireless Adapter:
```
sudo ip link show
```
3. Run the script! 
```
sudo python <file-name>.py
```
(Run with **sudo** privileges to enable full functionality)

## Screenshots and Demos
![](https://github.com/PenGuiR-ldar/Network-Analyser-AP-Reporter/blob/main/demo_images/vendor_info.png)

### Network Scanner Demo (No Vendor Info)
![](https://github.com/PenGuiR-ldar/Network-Analyser-AP-Reporter/blob/main/demo_images/analyser_demo_scene1.gif)

