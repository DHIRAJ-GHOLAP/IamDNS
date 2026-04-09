import socket
import threading
import time
import subprocess
import re
from scapy.all import *
from database import Database

class HardwareManager:
    @staticmethod
    def get_adapter_capabilities(iface):
        """Detect adapter details using iw and nl80211."""
        caps = {"monitor": False, "dual_band": False, "enhanced": False, "vendor": "Unknown"}
        try:
            # Get vendor via ethtool or generic iface name
            res = subprocess.run(["iw", "dev", iface, "info"], capture_output=True, text=True)
            phy_match = re.search(r"phy#(\d+)", res.stdout)
            if phy_match:
                phy = f"phy{phy_match.group(1)}"
                info = subprocess.run(["iw", "phy", phy, "info"], capture_output=True, text=True)
                if "monitor" in info.stdout.lower():
                    caps["monitor"] = True
                if "5200 MHz" in info.stdout:
                    caps["dual_band"] = True
                
                # Enhanced support check (common chipsets like Alfa/TP-Link)
                if any(x in info.stdout.lower() for x in ["atheros", "realtek", "mediatek", "alfa"]):
                    caps["enhanced"] = True
        except:
            pass
        return caps

class FingerprintEngine:
    @staticmethod
    def identify_os(packet):
        """Passive OS identification based on TTL and Window Size."""
        if not packet.haslayer(IP):
            return None, None
        
        ttl = packet[IP].ttl
        window = 0
        if packet.haslayer(TCP):
            window = packet[TCP].window

        # Basic TTL signatures
        if ttl <= 64:
            if window == 65535: return "FreeBSD/OpenBSD", "BSD"
            return "Linux", "Linux 2.6+"
        elif ttl <= 128:
            return "Windows", "Windows 7/10/11"
        elif ttl <= 255:
            return "Solaris/Cisco", "Network Infrastructure"
        
        return "Unknown", "Unknown"

class DeepScanner:
    def __init__(self, db: Database):
        self.db = db
        self.stop_event = threading.Event()
        self.signatures = self._load_signatures()

    def _load_signatures(self):
        try:
            with open("signatures.json", "r") as f:
                return json.load(f)
        except:
            return {"tcp": {}, "banners": {}}

    def banner_grab(self, ip, port):
        """Custom banner grabbing for common services."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect((ip, port))
            
            # Protocol-specific probes
            if port in [80, 8080, 443]:
                s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 21:
                pass # FTP sends greeting on connect
            
            banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
            s.close()
            return banner
        except:
            return None

    def _check_nmap(self):
        """Detect if nmap is available on the system."""
        try:
            res = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
            return res.returncode == 0
        except:
            return False

    def passive_scan(self, iface, timeout=30):
        """Stealth Mode: Sniffing only."""
        def prn(pkt):
            if pkt.haslayer(Ether):
                mac = pkt[Ether].src
                ip = pkt[IP].src if pkt.haslayer(IP) else None
                
                os_family, os_gen = FingerprintEngine.identify_os(pkt)
                self.db.upsert_host(mac, ip=ip, os_f=os_family, os_g=os_gen)

        sniff(iface=iface, prn=prn, timeout=timeout, store=0)

    def active_scan(self, iface, target_range, mode='balanced'):
        """Balanced or Aggressive Scan."""
        # Check if we should use Nmap for Aggressive mode
        if mode == 'aggressive' and self._check_nmap():
            self._nmap_scan(iface, target_range)
            return

        # Fallback / Balanced mode: Scapy based
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=target_range),
                     timeout=5, iface=iface, verbose=False)
        
        discovered = {} # Use dict for deduplication
        for sent, rcv in ans:
            mac = rcv.hwsrc
            ip = rcv.psrc
            discovered[mac] = ip
            self.db.upsert_host(mac, ip=ip)
        
        for mac, ip in discovered.items():
            if mode == 'aggressive':
                # Aggressive Scapy scan
                common_ports = [int(p) for p in self.signatures.get("tcp", {}).keys()]
                for port in common_ports:
                    syn_pkt = IP(dst=ip)/TCP(dport=port, flags="S")
                    res = sr1(syn_pkt, timeout=0.5, verbose=0)
                    if res and res.haslayer(TCP) and res[TCP].flags == 0x12: # SA
                        banner = self.banner_grab(ip, port)
                        self.db.add_service(mac, port, 
                                          service=self.signatures["tcp"].get(str(port), "Unknown"), 
                                          version=banner)
                        send(IP(dst=ip)/TCP(dport=port, flags="R"), verbose=0)

    def _nmap_scan(self, iface, target_range):
        """Nmap-accelerated scan with XML parsing."""
        try:
            # -sV for versions, -O for OS, --system-dns to avoid delays
            cmd = ["nmap", "-sV", "-O", "-e", iface, target_range, "-oX", "-"]
            res = subprocess.run(cmd, capture_output=True, text=True)
            # Minimal parsing of Nmap XML (regex for speed in this demo)
            # In a full app, we would use an XML parser.
            hosts = re.findall(r'<host>.*?</host>', res.stdout, re.DOTALL)
            for h_xml in hosts:
                ip_match = re.search(r'addr="([^"]+)" addrtype="ipv4"', h_xml)
                mac_match = re.search(r'addr="([^"]+)" addrtype="mac"', h_xml)
                os_match = re.search(r'<osmatch name="([^"]+)"', h_xml)
                
                if ip_match and mac_match:
                    ip = ip_match.group(1)
                    mac = mac_match.group(1)
                    os_gen = os_match.group(1) if os_match else None
                    self.db.upsert_host(mac, ip=ip, os_f=os_gen)
                    
                    # Parsed services
                    svcs = re.findall(r'<port protocol="tcp" portid="(\d+)"><state state="open".*?service name="([^"]+)".*?product="([^"]+)"', h_xml, re.DOTALL)
                    for p, s, v in svcs:
                        self.db.add_service(mac, int(p), service=s, version=v)
        except Exception as e:
            print(f"Nmap error: {e}")

    def guess_service(self, port):
        return self.signatures["tcp"].get(str(port), "Unknown")
