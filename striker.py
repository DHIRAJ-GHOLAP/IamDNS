import os
import subprocess
import signal
import time
import threading
import re
from pathlib import Path

class StrikerEngine:
    def __init__(self, iface_ap="wlan1", iface_inet="eth0"):
        self.iface_ap = iface_ap
        self.iface_inet = iface_inet
        self.ip_ap = "10.42.0.1"
        self.netmask = "255.255.255.0"
        
        self.hostapd_proc = None
        self.dnsmasq_proc = None
        
        self.conf_dir = Path("/tmp/iamdns_striker")
        self.conf_dir.mkdir(parents=True, exist_ok=True)
        
        self.running = False

    def _cleanup_processes(self):
        """Kills any existing hostapd/dnsmasq/portal instances."""
        subprocess.run(["pkill", "hostapd"], capture_output=True)
        subprocess.run(["pkill", "dnsmasq"], capture_output=True)
        subprocess.run(["pkill", "-f", "portal.py"], capture_output=True)
        time.sleep(1)

    def _setup_network(self, enable=True, rate_limit=None):
        """Sets up IP forwarding, NAT, and optional Traffic Shaping."""
        state = "1" if enable else "0"
        subprocess.run(["sysctl", "-w", f"net.ipv4.ip_forward={state}"], capture_output=True)
        
        if enable:
            # Clear old rules and tc qdiscs
            subprocess.run(["iptables", "-F"], capture_output=True)
            subprocess.run(["iptables", "-t", "nat", "-F"], capture_output=True)
            subprocess.run(["tc", "qdisc", "del", "dev", self.iface_ap, "root"], capture_output=True)
            
            # Set up NAT
            subprocess.run(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", self.iface_inet, "-j", "MASQUERADE"], capture_output=True)
            subprocess.run(["iptables", "-A", "FORWARD", "-i", self.iface_ap, "-o", self.iface_inet, "-j", "ACCEPT"], capture_output=True)
            subprocess.run(["iptables", "-A", "FORWARD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"], capture_output=True)
            
            # Traffic Shaping (Optional) - Simple rate limit in kbit
            if rate_limit:
                subprocess.run(["tc", "qdisc", "add", "dev", self.iface_ap, "root", "tbf", 
                               "rate", f"{rate_limit}kbit", "latency", "50ms", "burst", "1540"], capture_output=True)
            
            # DNS Redirection to Local Engine
            subprocess.run(["iptables", "-t", "nat", "-A", "PREROUTING", "-i", self.iface_ap, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to", f"{self.ip_ap}:53"], capture_output=True)
            
            # Assign IP to AP interface
            subprocess.run(["ip", "link", "set", self.iface_ap, "up"], capture_output=True)
            subprocess.run(["ip", "addr", "add", f"{self.ip_ap}/{self.netmask}", "dev", self.iface_ap], capture_output=True)
        else:
            subprocess.run(["iptables", "-F"], capture_output=True)
            subprocess.run(["iptables", "-t", "nat", "-F"], capture_output=True)
            try:
                subprocess.run(["tc", "qdisc", "del", "dev", self.iface_ap, "root"], capture_output=True)
            except: pass

    def create_hostapd_conf(self, ssid="IamDNS_Striker", channel=6, hw_mode="g", isolate=True):
        conf_path = self.conf_dir / "hostapd.conf"
        content = f"""
interface={self.iface_ap}
driver=nl80211
ssid={ssid}
hw_mode={hw_mode}
channel={channel}
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
ap_isolate={'1' if isolate else '0'}
"""
        with open(conf_path, "w") as f:
            f.write(content.strip())
        return str(conf_path)

    def create_dnsmasq_conf(self, portal_mode=True):
        conf_path = self.conf_dir / "dnsmasq.conf"
        # range: 10.42.0.10 -> 10.42.0.250
        content = f"""
interface={self.iface_ap}
dhcp-range=10.42.0.10,10.42.0.250,12h
dhcp-option=3,{self.ip_ap}
dhcp-option=6,{self.ip_ap}
server=8.8.8.8
log-queries
log-dhcp
"""
        if portal_mode:
            # Spoof ALL DNS to local (Captive Portal)
            content += f"\naddress=/#/{self.ip_ap}"
            
        with open(conf_path, "w") as f:
            f.write(content.strip())
        return str(conf_path)

    def start(self, ssid="IamDNS_Striker", channel=6, portal_mode=True, rate_limit=None, isolate=True):
        if self.running: return False
        
        self._cleanup_processes()
        self._setup_network(enable=True, rate_limit=rate_limit)
        
        h_conf = self.create_hostapd_conf(ssid=ssid, channel=channel, isolate=isolate)
        d_conf = self.create_dnsmasq_conf(portal_mode=portal_mode)
        
        try:
            self.hostapd_proc = subprocess.Popen(["hostapd", h_conf], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.dnsmasq_proc = subprocess.Popen(["dnsmasq", "-C", d_conf, "-d"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.running = True
            return True
        except Exception as e:
            print(f"Striker start failed: {e}")
            self.stop()
            return False

    def stop(self):
        if self.hostapd_proc:
            self.hostapd_proc.terminate()
        if self.dnsmasq_proc:
            self.dnsmasq_proc.terminate()
        
        self._setup_network(enable=False)
        self._cleanup_processes()
        
        self.running = False
        return True

    def get_nearby_ssids(self):
        """Scans for nearby APs using the AP interface."""
        try:
            # Use iw to scan
            res = subprocess.run(["iw", "dev", self.iface_ap, "scan"], capture_output=True, text=True)
            ssids = re.findall(r'SSID: (.*)', res.stdout)
            return sorted(list(set([s.strip() for s in ssids if s.strip()])))
        except:
            return []

    def get_clients(self):
        """Parses dnsmasq.leases to get current clients."""
        clients = []
        try:
            lease_file = "/var/lib/misc/dnsmasq.leases"
            if os.path.exists(lease_file):
                with open(lease_file, "r") as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) >= 4:
                            clients.append({
                                "expiry": parts[0],
                                "mac": parts[1],
                                "ip": parts[2],
                                "hostname": parts[3]
                            })
        except:
            pass
        return clients
