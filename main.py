#Prototype Final Project: 'Wireless Network Surveyor & Rogue AP Detector'
# FOR AUTHORIZED AND EDUCATIONAL USE ONLY.
# Run with: sudo python <program name>


import scapy.all as scapy # type: ignore
from ipaddress import ip_address
from threading import Event, Thread
import time, signal, socket, threading, statistics

lookupinfo = []
vendorpath = bool
min_s = 8
th_db = 4

def keyboardInt (interface): #Automates Keyboard interruption
    import subprocess
    print ("\nInterrupt Detected: Stopping Program ")
    subprocess.run(["iw", interface, "set", "type", "managed"])
    subprocess.run(["nmcli", "device", "set", interface, "managed", "yes"])

def permscheck():
    print ("\n----------")
    print ("Please Run with Admin Privileges")
    print ("---------------\n")

def process_valids(prompt, AcceptNo): #Check to simplify Yes/No Questions
    try:
        while True:
            answer = input(prompt).strip().lower()
            if answer in ("yes", "no"):
                if answer == "yes":
                    return True
                if AcceptNo:
                    break    
            print("Please Respond with Yes / No")
    except KeyboardInterrupt:
        print ("\n Quitting..")
        exit

def dev_scan_inputs(): #Validate target IPaddr & Range        
    while True:
        target_ip = input("Enter target IP address: ").strip()
        try:
            ip_address(target_ip)
        except ValueError:
            print("Invalid IP address. Please try again.\n")
            continue
        try:
            min_port = int(input("Enter minimum port number: ").strip())
            max_port = int(input("Enter maximum port number: ").strip())
        except ValueError:
            print("Ports must be whole numbers.\n")
            continue

        if not (1 <= min_port <= max_port <= 65535):
            print("Enter a port range from 1 to 65535, with minimum <= maximum.\n")
            continue

        return target_ip, min_port, max_port

open_ports = []
closed_ports = []
lock = threading.Lock()
network_name = []

def tcp_connect(target_ip, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        sock.connect((target_ip, port))
        with lock:
            open_ports.append(port)
    except (socket.timeout, ConnectionRefusedError, OSError):
        with lock:
            closed_ports.append(port)
    finally:
        sock.close()

def scanautomate(target_ip, min_port, max_port):
    threads = []
    for port in range(min_port, max_port + 1):
        t = threading.Thread(target=tcp_connect, args=(target_ip, port))
        threads.append(t)
        t.start()
    for t in threads:
        t.join()

def scan_ports(target_ip, min_port, max_port):
    print(f"\nTargeting {target_ip}, ports {min_port}-{max_port}.")
    scanautomate(target_ip, min_port, max_port)
    print("---------------------")
    print(f"Port scan of {target_ip} completed. {max_port - min_port + 1} port(s) scanned.")
    print(f"\nOpen ports: {sorted(open_ports)}")
    print(f"\nClosed/unknown ports: {len(closed_ports)}")

#-----Wifi Scanning----
networks = {}
hidenetworks = []
comparecrypt = []
hidden_ssid = set()
rssi_log = {} #bssid {ssid: rssi: dbm}


def interpretbeacon(pkt): #SSID / BSSID Packet Analysis for Beacon Packets
    if pkt.haslayer(scapy.Dot11Beacon):
        bssid = pkt.addr2
        ssid = pkt.info.decode(errors="ignore")
        tempnet = []
        dbm_signal = getattr(pkt, "dBm_AntSignal", None)
        if dbm_signal is None:
            return
        hidden_bssid = set()
        if not ssid or set(ssid) == {"\x00"}:
            ssid = "Hidden SSID Name"
            if bssid not in hidden_bssid:
                hidden_bssid.add(bssid)
                hidenetworks.append((ssid,bssid))
        stats = pkt[scapy.Dot11Beacon].network_stats()
        channel = stats.get("channel")
        encryptionlevel = stats.get("crypto")
        
        tempnet.append([ssid,dbm_signal,channel,encryptionlevel])
        
        entry = networks.get(bssid)
        if entry is None:
            networks[bssid] = {
                "ssid": ssid, "channels": {channel},
                "sig_min": dbm_signal, "sig_max": dbm_signal,
                "encryption": set(encryptionlevel or []), "seen": 1,
            }
            network_name.append(ssid)
            comparecrypt.append((ssid, bssid, encryptionlevel))
            print(f"New: {ssid} | {bssid}| {channel} | {encryptionlevel}")
        else:
            entry["channels"].add(channel)
            entry["sig_min"] = min(entry["sig_min"], dbm_signal)
            entry["sig_max"] = max(entry["sig_max"], dbm_signal)
            entry["encryption"] |= set(encryptionlevel or [])
            entry["seen"] += 1

def change_channel(interface, stop_event, channel_errors): #Periodic Channel Switching. Call within scan_wifi
    import subprocess
    channels = (tuple(range(1,12)))

    while not stop_event.is_set():
        for channel in channels:
            if stop_event.is_set():
                return
            try:
                subprocess.run(["iw", "dev", interface, "set", "channel", str(channel)],check=True, capture_output=True)
            except (OSError, subprocess.CalledProcessError) as error:
                channel_errors.append(error)
                stop_event.set()
                return
            except KeyboardInterrupt:
                keyboardInt(interface)
                break
            if stop_event.wait(0.2):
                return

def change_mode():     #Sets Up Monitor Mode & Interface
    try: 
        import netifaces #type: ignore
        import subprocess
    except ModuleNotFoundError:
        print ("----------------------------------------")
        print ("\n Importation Problem Identified. Remediate / Switch to Linux!\n")
        print ("----------------------------------------\n")
    
    #Shows Available Wireless Interfaces, stripping incorrect ones
    available_interfaces = netifaces.interfaces()
    for interface in available_interfaces.copy():
        result = subprocess.run(["iwconfig", interface], capture_output=True, text=True)
        if "no wireless extensions" in (result.stdout + result.stderr).lower():
            available_interfaces.remove(interface)
    available_interfaces = [interface.strip() for interface in available_interfaces]
    interface = str()
    if process_valids("Allow permission to scan interfaces & display? (Yes/No) ", AcceptNo = True):
        print(f"\n{available_interfaces}")
        print("The Above are the Available Wireless Interfaces")
        
    while interface == "" or interface not in available_interfaces:
        try:
            interface = input("\nWhat Interface will you be using? ").strip()
            if interface in available_interfaces:
                break
            print(f"Invalid interface selected. Choose from: {available_interfaces}")
            time.sleep(1)
        except KeyboardInterrupt:
            print ("\nExiting Program.")
            time.sleep(0.4)
            if profess_valids("Would you like to scan targets ports? ", AcceptNo = True):
                target_ip, min_port, max_port = dev_scan_inputs()
                scan_ports(target_ip, min_port, max_port)
                exit()

    try:
        subprocess.run (["nmcli", "device", "set", interface, "managed", "no"], check=True)
        subprocess.run (["ip", "link", "set", interface, "down"], check=True)
        subprocess.run(["macchanger", "-r", interface], check=True)
        print (f"\nConfiguring {interface} to Packet Capturing...")
        time.sleep(0.9)
        
        subprocess.run(["iw", interface, "set", "type", "monitor"], check=True)
        time.sleep(1)
        subprocess.run (["ip", "link", "set", interface, "up"], check=True)
        subprocess.run(["iwconfig", interface], check=True)
        time.sleep(0.4)
        
        print("\nMonitor Mode Enabled Successfully..")
        time.sleep(0.8)
        
        return interface
    except subprocess.CalledProcessError: #Prevents error from stopping program.
        time.sleep(0.8)
        print ("--------------------")
        print (f"\n{interface} is not able to complete the switch. Restarting...")
        print ("--------------------\n")
        keyboardInt(interface)
        time.sleep(3)
        change_mode()
    except EOFError:
        print ("\nQuit Protocol Detected. Ending Commands")

def scantimer(stop_event): #3 Minute Timer until completion
    stop_event.wait(180)
    stop_event.set()

def log_rssi(pkt): #Attach RSSI to BSSID for later analysis
    rssi = getattr(pkt, "dBm_AntSignal", None)
    bssid = pkt.addr2
    if rssi is None or bssid not in networks:
        return
    entry = rssi_log.setdefault(bssid, {"ssid": networks[bssid]["ssid"], "rssi": []})
    entry["rssi"].append(rssi)

def pktsniff(pkt): #Interpet Beacon & Probe Response Packets, Log RSSI & Dbm Signal Strength
    if pkt.haslayer(scapy.Dot11Beacon) and pkt.addr2 is not None:
        interpretbeacon(pkt)
        log_rssi(pkt)
    elif pkt.haslayer(scapy.Dot11ProbeResp):
        hssid = pkt.info.decode(errors="ignore")
        hbssid = pkt.addr2
        if not hssid or set(hssid) == {"\x00"}:
            hidden_ssid.add(hbssid)

def wifi_scan(): #Main Wifi-Scanner Function. Calls all other functions to perform scanning, channel hopping, and logging
    interface = change_mode()
    stop_event = Event()
    channel_errors = []
    
    old_handling = signal.signal(signal.SIGINT, lambda s, f: stop_event.set())
    channel_changer = Thread(target=change_channel,args=(interface, stop_event, channel_errors),daemon=True)
    scan_timer = Thread(target=scantimer, args=(stop_event,), daemon=True)
    
    print ("Scanning for Networks...\n")
    scan_timer.start()
    channel_changer.start()

    try:
        print ("Press Ctrl+C whenever you want to prematurely end the scanner")
        while not stop_event.is_set():
            scapy.sniff(iface=interface,timeout=2,prn=pktsniff,store=False, stop_filter=lambda p: stop_event.is_set())

    except KeyboardInterrupt:
        keyboardInt(interface)
    except PermissionError:
        print ("Unable to perform Operation\n"); permscheck()
    except TypeError:
        print ("Incorrect Configuration from Sniff Interface\n")
        exit
    finally:
        stop_event.set()
        signal.signal(signal.SIGINT, old_handling)
        channel_changer.join()
        print ("\n3-Minute Timer Completed. Ending Network Scan")
        keyboardInt(interface)
        
    troubleshootq = False

    if channel_errors and troubleshootq == True:
        print ("\nRuntime Errors Below:")
        time.sleep(0.2)
        print (f"\n {channel_errors}")
        print (f"\nPlease check your setup to confirm accurate analysis.")
    time.sleep(1)
    
    print ("\nNetwork Scan Completed!\n")

#-----End Wifi Scanning----

count = 0
def networkstats(): #Highlights: Hidden Networks, Weak Encryption, Suspicious SSID Names
    time.sleep(1.1)
    print ("\n-----------------------------------")
    print ("Reported Networks Found:\n")

    #Remove all "Hidden SSID Name" instances for identified names
    network_names = [i for i in network_name if i !="Hidden SSID Name"]
    netnames = set(network_names)
    for networkname in netnames:
        print (networkname)
        time.sleep(0.2)
    print ("\n----------------")
    hidenets = list(dict.fromkeys((hidenetworks)))
    if len(hidenetworks)==0:
        time.sleep(0.5)
        print ("\nNo Hidden Networks detected with this timeframe.")
    else:
        time.sleep(0.7)
        print (f"{len(hidenets)} Networks or APs were hidden!")
        if process_valids("Would you like to know the MAC Addresses? (Only 10 Max) ", AcceptNo=True):
            count = min(10, len(hidenets))
            thing = 0
            time.sleep(0.1)
            while thing < count:
                print (hidenets[thing])
                thing +=1
                time.sleep(0.8)
                
            print (f"\nDisplayed {count} Hidden Network(s)")
        
    time.sleep(1.3)
    #Identify Networks with: WEP / WPA / No Encryption
    weakCrypts = { "WEP", "WPA", "None", "OPN", "WPA/PSK"}   
    weaknetworks = []

    for item in comparecrypt:
        items = str(item[2])        
        itemss = items[2:]
        itemss = itemss[:-2]
        if itemss in weakCrypts:
            weaknetworks.append((item[0], item[2]))   # (SSID, encryption)
    if len(weaknetworks) == 0:
        time.sleep(0.9)
        print("\nNo insecure networks found.")
    else:
        print(f"\n{len(weaknetworks)} insecure network(s) found:")
        for pieces in weaknetworks:
            time.sleep(0.5)
            print(f"Network: {pieces[0]}  Encryption: {pieces[1]}")

    #Flag Suspicious SSID Names
    time.sleep(0.5)
    suspicious_names = ['Free', 'xfinitywifi', 'Guest', 'cablewifi', 'NETGEAR', 'iPhone', 'Tp-link', 'Public', 'XFINITY']
    odd_name_networks = [i for i in network_names if i in suspicious_names]

    if len(odd_name_networks) <= 0:
        time.sleep(0.9)
        print ("\nNo Suspiciously Named Wifi Found!\n")
    else:
        print (f"\n {len(odd_name_networks)} Network(s) were found to have suspicious names. They appear as follows:")
        for odd_names in odd_name_networks:
            time.sleep(0.5)
            print(f"{len(odd_names)}: {odd_names}")

def rssi_to_dist(rssi): #RSSI Converter to Meters
    try:
        return round(10 ** ((-40 - rssi) / (10 * 2.7)), 1)
    except TypeError:
        return

def rssi_states(readings): #Interpret RSSI readings to show average dist & bearing
    n = len(readings)
    chunks = [readings[i*n//4:(i+1)*n//4] for i in range(4)]
    med = [statistics.median(c) if c else None for c in chunks]
    return dict(zip(("Original", "second", "third", "latest"), med))

def fmt_state(rssi): #Format RSSI reading for display, including estimated distance in meters
    return "   n/a   " if rssi is None else f"{rssi:6.1f} dBm ({rssi_to_dist(rssi)} m)"

def rssi_report():
    time.sleep(0.8)
    if not rssi_log:
        print("\nNo RSSI / Signal Strength Data was detected during this scan.")
        return
    ranked = sorted(rssi_log.items(), key=lambda kv: statistics.mean(kv[1]["rssi"]), reverse=True)

    while True:
        raw = input(f"\nHow many of the closest APs to show? (1-{len(ranked)}): ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(ranked):
            top = int(raw)
            break
        print(f"Please enter a number between 1 and {len(ranked)}.")

    closer = farther = stable = 0
    for bssid, data in ranked[:top]:
        s = rssi_states(data["rssi"])
        try:
            delta = rssi_to_dist(s["latest"]) - rssi_to_dist(s["original"])
            if len(data["rssi"] < min_s:
                trend, stable = "Not enough data", None
                unknown +=1
            else:
                delta_db = s["latest"] - s["original"]
                if abs(delta_db) < th_db:
                    trend, stable = "Stable", stable +1
                elif delta_db > 0:
                    trend, closer = "Getting Closer", closer +1
                else:
                    trend, farther = "Moving away", farther +1
            avgt = list(s.values())
            avgss = sum(avgt) / len(avgt)
            avgdist = rssi_to_dist(avgss)

            print ("\n")
            print(f"\nNetwork: '{data['ssid'] or '<hidden>'}' | BSSID: {bssid} | Samples: {len(data['rssi'])}")
            print(f"  Original: {fmt_state(s['original'])}")
            print(f"  Second:   {fmt_state(s['second'])}")
            print(f"  Third:    {fmt_state(s['third'])}")
            print(f"  Latest:   {fmt_state(s['latest'])}")
            print(f"  Trend: {trend} ({avgdist} m) | Avg Strength: {avgss} dB")
            time.sleep(0.8)
        except TypeError: # Not enough data. Check th_db for threshold
            print(f"\nNetwork: '{data['ssid'] or '<hidden>'}' | BSSID: {bssid} | Samples: {len(data['rssi'])}")
            print(f"  Original: {fmt_state(s['original'])}")
            print(f"  Second:   {fmt_state(s['second'])}")
            print(f"  Third:    {fmt_state(s['third'])}")
            print(f"  Latest:   {fmt_state(s['latest'])}")
            print(f" Could not accurately approximate average or RSSI Conversion.")
            continue
    # Summary at the end
    best_bssid, best = ranked[0]
    print("\n---------RSSI Summary-----------------")
    print(f"APs tracked: {len(ranked)} | Shown: {top}")
    print(f"Closest AP: '{best['ssid'] or '<hidden>'}' ({best_bssid}), "f"latest ~{rssi_to_dist(best['rssi'][-1])} m")
    print(f"Of the {top} shown: {closer} getting closer, {farther} moving away, {stable} stable")

def is_private_mac (mac): #Check for locally administered MAC addresses
    return int(mac[1], 16) & 0b10 != 0

def morestats(comparecrypt, retry=True): #Display: Network Differentiation, Hidden SSID Names and RSSI Location Analysis
    from mac_vendor_lookup import MacLookup as mcL, VendorNotFoundError
    lookup = mcL()
    counter1 = counter2 = counter3 = 0   # routers/access points (vendor found) | private/randomized MACs (hotspots)
    #routers | private/randomized MACs | Vendors not in the database
    unknown_aps = []
    print ("----------------------------")
    for s in comparecrypt:
        if is_private_mac(s[1]):
            print(f" Network: '{s[0]}', is likely a Self-Hosted Network")
            counter2 += 1
            lookupinfo.append((s[0], s[1], "Private/Randomized MAC"))
            continue
        try: 
            mctest = lookup.lookup(s[1])
        except (VendorNotFoundError, KeyError):
            time.sleep(0.2)
            print(f" Network: '{s[0]}', Vendor Unknown")
            unknown_aps.append((s[0], s[1]))
            counter3 += 1
            lookupinfo.append((s[0], s[1], "Unknown Vendor"))
            continue
        print(f" Network: '{s[0]}', is likely a Router / Access Point")
        counter1 += 1
        time.sleep(0.3)
        lookupinfo.append((s[0], s[1], mctest))
        
    if retry and counter3 > (len(comparecrypt) * 0.5):
        time.sleep(0.4)
        print ("\nHaving difficulties in identifying these networks, attempting update")
        mcL().update_vendors()
        return morestats(comparecrypt, retry=False)
    print ("Router Networks: ", counter1,"Hotspot Networks: ", counter2)
    print ("Unknown Networks: ", counter3)

    if process_valids("Would you like to see the Vendor Info of the Networks? ", AcceptNo= True):
        time.sleep(0.3)
        print ("\n------------Vendor Information------------------------------")
        for info in lookupinfo:
            print(f" Network: '{info[0]}', BSSID: {info[1]}, Vendor: {info[2]}")
            time.sleep(0.4)
    if process_valids("\nWould you like to export the Vendor Information to a CSV file? ", AcceptNo=True):
        vendorpath = True
        time.sleep(0.9)
        print ("\nVendor Information saved to be exported with Network Results.")
    
    if unknown_aps:
        time.sleep(1.5)
        print ("\nUnknown Vendor APs:")
        for ssid, bssid in unknown_aps:
            print(f" Network: '{ssid}', BSSID: {bssid}")
            time.sleep(0.3)
    time.sleep(0.5)
    print ("\n------------------------------------")
    
    
    #RSSI Location Analysis (Signal Strength & Distance)
    print ("RSSI Location Analysis: Changes of Network Distance over Time")
    time.sleep(0.8)
    rssi_report()    
    time.sleep(0.3)
    print ("\n-----------------Analysis Reminder-----------")
    print(" 'Getting Closer'  or 'Moving Away' can be signal attenuation.")
    print ("Remember how the Device Host is moving for the overall trend")
    print("--------------------------------------------------\n")

    #Hidden SSID Name Reveal (Probe Responses / Association Frames w/ BSSID)
    if len(hidden_ssid) == 0 or len(hidenetworks) == 0:
        time.sleep(0.4)
        print ("\nNo Hidden SSID Names were detected during this scan.\n")
        
    else:
        print (f"\n{len(hidden_ssid)} Hidden SSID Names were detected during this scan. They appear as follows:")
        for hn in hidden_ssid:
            time.sleep(0.3)
            print(f"Hidden SSID of BSSID: {hn}")

def netstats_export(vendorpath):
    import csv
    path="scan_results.csv"
    with open(path, "w", newline="") as f:
        writ = csv.writer(f)
        writ.writerow(["Wireless Network Surveyor & Rogue AP Detector Scan Results"])
        writ.writerow(["SSID", "BSSID", "Channels", "Encryption", "Sig Min", "Sig Max", "Beacons"])
        for bssid, n in networks.items():
            writ.writerow([n["ssid"], bssid, sorted(c for c in n["channels"] if c), sorted(n["encryption"]), n["sig_min"], n["sig_max"], n["seen"]])
        if vendorpath:
            writ.writerow(["----------------------"])
            writ.writerow(["Vendor Information:"])
            writ.writerow(["SSID", "BSSID", "Vendor"])
            for info in lookupinfo:
                writ.writerow([info[0], info[1], info[2]])
                
    time.sleep(0.8)
    print(f"\nScan Results saved to {path}")

def main(): #Base Compiler of wifi_scan(), networkstats(), morestats(), and scan_ports() functions
    print ("Wireless Network Surveyor & AP Detector. Made for CNIT 176!")

    if process_valids("Would you like to scan for nearby Networks? ", AcceptNo= True):
        wifi_scan()
        if process_valids("Would you like to see the statistics of said Networks? ", AcceptNo= True):
            networkstats()
        if process_valids("Would you like to see additonal Network Information? ", AcceptNo= True):
            morestats(comparecrypt,retry=True )
        if process_valids("Would you like to export the scan results to a CSV file? ", AcceptNo= True):
            netstats_export(vendorpath)

    if process_valids("Would you like to scan a targets ports? ", AcceptNo= True):
        target_ip, min_port, max_port = dev_scan_inputs()
        scan_ports(target_ip, min_port, max_port)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        keyboardInt(interface) # type: ignore
    except PermissionError:
        permscheck()
    except EOFError:
        exit()
