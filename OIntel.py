#!/usr/bin/env python3
"""
OIntel - Open Source Intelligence Tool

This tool provides various OSINT capabilities including:
- Domain/IP reconnaissance
- Email harvesting
- Social media username checking
- Subdomain enumeration
- DNS record analysis
- Metadata extraction
- Web scraping
- Geolocation mapping
- Dark web monitoring (simulated)

Requirements:
pip install requests beautifulsoup4 dnspython python-whois pillow folium tqdm colorama shodan pyexifinfo censys tweepy censys pydnsbl
"""

import os
import re
import sys
import json
import time
import socket
import argparse
import ipaddress
import datetime
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Union, Optional

try:
    import requests
    import dns.resolver
    import whois
    from tqdm import tqdm
    from colorama import Fore, Style, init
    from bs4 import BeautifulSoup
    import folium
    from PIL import Image
    from PIL.ExifTags import TAGS
    import pydnsbl
except ImportError:
    print("Missing required packages. Please install them using:")
    print("pip install requests beautifulsoup4 dnspython python-whois pillow folium tqdm colorama pydnsbl")
    sys.exit(1)

# Initialize colorama
init(autoreset=True)

def print_banner():
    """Print a cool ASCII art banner for OIntel."""
    banner = f"""
{Fore.CYAN} 
  ██████╗ ██╗███╗   ██╗████████╗███████╗██╗     
 ██╔═══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║     
 ██║   ██║██║██╔██╗ ██║   ██║   █████╗  ██║     
 ██║   ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║     
 ╚██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗
  ╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝{Style.RESET_ALL}
                                                 
{Fore.YELLOW}[*] Open Source Intelligence Tool{Style.RESET_ALL} v1.0
{Fore.BLUE}[*] Advanced Reconnaissance Framework{Style.RESET_ALL}
--------------------------------------------------"""
    print(banner)
    

class PyOSINT:
    """Main OSINT class that handles all intelligence gathering operations."""
    
    def __init__(self, target: str = None, output_dir: str = "results", api_keys: Dict[str, str] = None):
        """
        Initialize the OSINT tool.
        
        Args:
            target: Initial target (domain, IP, email, username)
            output_dir: Directory to save results
            api_keys: Dictionary of API keys for various services
        """
        self.target = target
        self.output_dir = output_dir
        self.api_keys = api_keys or {}
        self.results = {}
        
        # Create output directory if it doesn't exist
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        self.user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        self.headers = {"User-Agent": self.user_agent}
        
        # Configure session for requests
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        
        # Dictionary of social media platforms for username checking
        self.social_media_platforms = {
            "twitter": "https://twitter.com/{}",
            "instagram": "https://www.instagram.com/{}",
            "facebook": "https://www.facebook.com/{}",
            "linkedin": "https://www.linkedin.com/in/{}",
            "github": "https://github.com/{}",
            "reddit": "https://www.reddit.com/user/{}",
            "youtube": "https://www.youtube.com/user/{}",
            "pinterest": "https://pinterest.com/{}",
            "tumblr": "https://{}.tumblr.com",
            "medium": "https://medium.com/@{}"
        }
        
        print(f"{Fore.CYAN}{Style.RESET_ALL} OIntel - Advanced Open Source Intelligence Tool")
        print(f"{Fore.YELLOW}[*] Initialized with target: {target if target else 'None'}")
        print(f"{Fore.YELLOW}[*] Output directory: {output_dir}")
    
    def save_results(self, filename: str = None) -> None:
        """Save results to JSON file."""
        if not filename:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            target_safe = re.sub(r'[^\w\-_]', '_', self.target) if self.target else "osint"
            filename = f"{target_safe}_{timestamp}.json"
        
        filepath = os.path.join(self.output_dir, filename)
        
        with open(filepath, 'w') as f:
            json.dump(self.results, f, indent=4, default=str)
        
        print(f"{Fore.GREEN}[+] Results saved to {filepath}")
    
    def is_ip_address(self, target: str) -> bool:
        """Check if the target is a valid IP address."""
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return False
    
    def is_domain(self, target: str) -> bool:
        """Check if the target is a valid domain."""
        domain_pattern = re.compile(
            r'^(?:[a-zA-Z0-9]'  # First character
            r'(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)'  # Subsequent characters and dot
            r'+[a-zA-Z]{2,}$'  # TLD
        )
        return bool(domain_pattern.match(target))
    
    def is_email(self, target: str) -> bool:
        """Check if the target is a valid email."""
        email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        return bool(email_pattern.match(target))

    def analyze_target(self, target: str = None) -> str:
        """
        Analyze the target and determine its type.
        
        Returns:
            str: Type of target ('ip', 'domain', 'email', 'username', or 'unknown')
        """
        if target:
            self.target = target
        
        if not self.target:
            return "unknown"
        
        if self.is_ip_address(self.target):
            return "ip"
        elif self.is_domain(self.target):
            return "domain"
        elif self.is_email(self.target):
            return "email"
        else:
            # Assume it's a username if not fitting other categories
            return "username"
    
    def analyze_ip(self, ip: str = None) -> Dict[str, Any]:
        """
        Gather information about an IP address.
        
        Args:
            ip: IP address to analyze (uses self.target if None)
            
        Returns:
            Dict containing IP information
        """
        if ip is None:
            ip = self.target
        
        print(f"{Fore.BLUE}[*] Analyzing IP address: {ip}")
        
        result = {
            "ip": ip,
            "geolocation": {},
            "reverse_dns": None,
            "blacklist_check": {},
            "ports": [],
            "asn_info": {}
        }
        
        # Geolocation
        try:
            response = self.session.get(f"https://ipinfo.io/{ip}/json")
            if response.status_code == 200:
                data = response.json()
                result["geolocation"] = data
                print(f"{Fore.GREEN}[+] Geolocation: {data.get('city', 'Unknown')}, {data.get('region', 'Unknown')}, {data.get('country', 'Unknown')}")
        except Exception as e:
            print(f"{Fore.RED}[!] Error fetching geolocation: {e}")
        
        # Reverse DNS
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            result["reverse_dns"] = hostname
            print(f"{Fore.GREEN}[+] Reverse DNS: {hostname}")
        except (socket.herror, socket.gaierror):
            result["reverse_dns"] = None
            print(f"{Fore.YELLOW}[!] No reverse DNS found")
        
        # IP reputation/blacklist check
        try:
            ip_checker = pydnsbl.DNSBLIpChecker()
            check_result = ip_checker.check(ip)
            result["blacklist_check"] = {
                "blacklisted": check_result.blacklisted,
                "categories": check_result.categories,
                "detected_by": list(check_result.detected_by)
            }
            
            if check_result.blacklisted:
                print(f"{Fore.RED}[!] IP is blacklisted on {len(check_result.detected_by)} services")
            else:
                print(f"{Fore.GREEN}[+] IP is not blacklisted")
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking blacklists: {e}")
        
        # Basic port scan (top 20 ports)
        common_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
        open_ports = []
        
        print(f"{Fore.BLUE}[*] Scanning common ports...")
        for port in tqdm(common_ports, desc="Port Scanning"):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                conn_result = s.connect_ex((ip, port))
                if conn_result == 0:
                    open_ports.append(port)
                    print(f"{Fore.GREEN}[+] Port {port} is open")
                s.close()
            except:
                pass
        
        result["ports"] = open_ports
        
        # Save results
        self.results["ip_analysis"] = result
        return result

    def analyze_domain(self, domain: str = None) -> Dict[str, Any]:
        """
        Gather information about a domain.
        
        Args:
            domain: Domain to analyze (uses self.target if None)
            
        Returns:
            Dict containing domain information
        """
        if domain is None:
            domain = self.target
        
        print(f"{Fore.BLUE}[*] Analyzing domain: {domain}")
        
        result = {
            "domain": domain,
            "whois": None,
            "dns_records": {
                "a": [],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "cname": [],
                "soa": []
            },
            "subdomains": [],
            "emails": [],
            "web_technology": {},
            "ssl_info": {}
        }
        
        # WHOIS information
        try:
            domain_whois = whois.whois(domain)
            result["whois"] = {
                "registrar": domain_whois.registrar,
                "creation_date": domain_whois.creation_date,
                "expiration_date": domain_whois.expiration_date,
                "updated_date": domain_whois.updated_date,
                "name_servers": domain_whois.name_servers,
                "status": domain_whois.status,
                "emails": domain_whois.emails
            }
            print(f"{Fore.GREEN}[+] WHOIS: Registrar = {domain_whois.registrar}")
            
            # Extract emails from WHOIS
            if domain_whois.emails:
                if isinstance(domain_whois.emails, list):
                    result["emails"].extend(domain_whois.emails)
                else:
                    result["emails"].append(domain_whois.emails)
                print(f"{Fore.GREEN}[+] Found {len(result['emails'])} email(s) in WHOIS")
        except Exception as e:
            print(f"{Fore.RED}[!] Error fetching WHOIS: {e}")
        
        # DNS Records
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                result["dns_records"][record_type.lower()] = [str(answer) for answer in answers]
                print(f"{Fore.GREEN}[+] {record_type} records: {len(result['dns_records'][record_type.lower()])}")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
                result["dns_records"][record_type.lower()] = []
        
        # IP analysis for the domain
        try:
            ip = socket.gethostbyname(domain)
            print(f"{Fore.BLUE}[*] Domain resolves to IP: {ip}")
            ip_results = self.analyze_ip(ip)
            result["ip_info"] = ip_results
        except socket.gaierror:
            print(f"{Fore.RED}[!] Could not resolve domain to IP")
        
        # Subdomain enumeration (simple)
        common_subdomains = ["www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", 
                            "smtp", "secure", "vpn", "m", "shop", "ftp", "api", "dev", "staging",
                            "app", "support", "portal", "admin", "test", "docs"]
        
        print(f"{Fore.BLUE}[*] Checking common subdomains...")
        for subdomain in tqdm(common_subdomains, desc="Subdomain Enumeration"):
            try:
                full_domain = f"{subdomain}.{domain}"
                ip = socket.gethostbyname(full_domain)
                result["subdomains"].append({"name": full_domain, "ip": ip})
                print(f"{Fore.GREEN}[+] Found subdomain: {full_domain} ({ip})")
            except socket.gaierror:
                pass
        
        # Website analysis
        try:
            response = self.session.get(f"http://{domain}", timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Extract all links
            links = [a.get('href') for a in soup.find_all('a', href=True)]
            result["website_links"] = links[:100]  # Limit to 100 links
            
            # Extract potential email addresses from the website
            email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
            found_emails = set(re.findall(email_pattern, response.text))
            
            # Filter out invalid emails
            valid_emails = [email for email in found_emails if self.is_email(email)]
            result["emails"].extend(valid_emails)
            result["emails"] = list(set(result["emails"]))  # Remove duplicates
            
            if valid_emails:
                print(f"{Fore.GREEN}[+] Found {len(valid_emails)} email(s) on website")
            
            # Check SSL (HTTPS)
            try:
                ssl_response = self.session.get(f"https://{domain}", timeout=10)
                result["ssl_info"]["has_ssl"] = True
                print(f"{Fore.GREEN}[+] Domain has SSL enabled")
            except:
                result["ssl_info"]["has_ssl"] = False
                print(f"{Fore.YELLOW}[!] Domain does not have SSL or it's misconfigured")
            
        except Exception as e:
            print(f"{Fore.RED}[!] Error analyzing website: {e}")
        
        # Save results
        self.results["domain_analysis"] = result
        return result

    def analyze_email(self, email: str = None) -> Dict[str, Any]:
        """
        Gather information about an email address.
        
        Args:
            email: Email to analyze (uses self.target if None)
            
        Returns:
            Dict containing email information
        """
        if email is None:
            email = self.target
        
        print(f"{Fore.BLUE}[*] Analyzing email: {email}")
        
        result = {
            "email": email,
            "domain": email.split('@')[1],
            "username": email.split('@')[0],
            "domain_info": None,
            "breach_info": {},
            "social_profiles": []
        }
        
        # Analyze the email domain
        domain_result = self.analyze_domain(result["domain"])
        result["domain_info"] = domain_result
        
        # Check email format validity
        if self.is_email(email):
            print(f"{Fore.GREEN}[+] Email format is valid")
            result["valid_format"] = True
        else:
            print(f"{Fore.RED}[!] Email format is invalid")
            result["valid_format"] = False
        
        # Check if domain has MX records (can receive email)
        if domain_result["dns_records"]["mx"]:
            print(f"{Fore.GREEN}[+] Domain has MX records - can receive emails")
            result["has_mx_records"] = True
        else:
            print(f"{Fore.YELLOW}[!] Domain doesn't have MX records - might not receive emails")
            result["has_mx_records"] = False
        
        # Check for username on social media
        print(f"{Fore.BLUE}[*] Checking username on social media...")
        self.check_username(result["username"])
        
        # Simulate breach check
        # Note: In a real tool, you might want to use the HaveIBeenPwned API or similar
        print(f"{Fore.YELLOW}[!] Note: This is a simulated breach check. For real checks, use HaveIBeenPwned API or similar services")
        result["breach_info"] = {
            "breach_detected": False,
            "note": "This is a simulated result. Use proper breach checking services for real results."
        }
        
        # Save results
        self.results["email_analysis"] = result
        return result

    def check_username(self, username: str = None) -> Dict[str, Any]:
        """
        Check username across various social media platforms.
        
        Args:
            username: Username to check (uses self.target if None)
            
        Returns:
            Dict containing username information
        """
        if username is None:
            username = self.target
        
        print(f"{Fore.BLUE}[*] Checking username: {username}")
        
        result = {
            "username": username,
            "platforms": {}
        }
        
        for platform, url_template in self.social_media_platforms.items():
            try:
                url = url_template.format(username)
                response = self.session.get(url, timeout=5)
                
                # Different platforms have different status codes for existing users
                if response.status_code == 200:
                    result["platforms"][platform] = {
                        "exists": True,
                        "url": url
                    }
                    print(f"{Fore.GREEN}[+] Found profile on {platform}: {url}")
                else:
                    result["platforms"][platform] = {
                        "exists": False
                    }
            except Exception:
                result["platforms"][platform] = {
                    "exists": False,
                    "error": True
                }
        
        # Save results
        self.results["username_analysis"] = result
        return result

    def extract_metadata(self, file_path: str) -> Dict[str, Any]:
        """
        Extract metadata from various file types.
        
        Args:
            file_path: Path to the file
            
        Returns:
            Dict containing metadata
        """
        if not os.path.exists(file_path):
            print(f"{Fore.RED}[!] File not found: {file_path}")
            return {"error": "File not found"}
        
        print(f"{Fore.BLUE}[*] Extracting metadata from: {file_path}")
        
        result = {
            "file": file_path,
            "size": os.path.getsize(file_path),
            "created": datetime.datetime.fromtimestamp(os.path.getctime(file_path)),
            "modified": datetime.datetime.fromtimestamp(os.path.getmtime(file_path)),
            "metadata": {}
        }
        
        # Handle different file types
        file_extension = os.path.splitext(file_path)[1].lower()
        
        # Images - using PIL/Pillow
        if file_extension in ['.jpg', '.jpeg', '.png', '.tiff', '.bmp']:
            try:
                with Image.open(file_path) as img:
                    # Extract EXIF data
                    exif_data = {}
                    if hasattr(img, '_getexif') and img._getexif():
                        for tag_id, value in img._getexif().items():
                            tag = TAGS.get(tag_id, tag_id)
                            exif_data[tag] = value
                    
                    result["metadata"] = {
                        "format": img.format,
                        "mode": img.mode,
                        "size": img.size,
                        "exif": exif_data
                    }
                    
                    # Check for GPS coordinates
                    if 'GPSInfo' in exif_data:
                        print(f"{Fore.YELLOW}[!] GPS data found in image")
                        result["metadata"]["has_gps"] = True
                    
                    print(f"{Fore.GREEN}[+] Extracted image metadata successfully")
            except Exception as e:
                print(f"{Fore.RED}[!] Error extracting image metadata: {e}")
        
        # For other file types, return basic file info
        else:
            print(f"{Fore.YELLOW}[!] Detailed metadata extraction not supported for {file_extension} files")
        
        # Save results
        if "file_metadata" not in self.results:
            self.results["file_metadata"] = []
        
        self.results["file_metadata"].append(result)
        return result

    def search_dark_web(self, query: str) -> Dict[str, Any]:
        """
        Simulate dark web search (Note: This is a simulated function as real dark web access requires specialized tools).
        
        Args:
            query: Search query
            
        Returns:
            Dict with simulated results
        """
        print(f"{Fore.YELLOW}[!] Dark web search is simulated for demonstration purposes")
        print(f"{Fore.BLUE}[*] Simulating dark web search for: {query}")
        
        result = {
            "query": query,
            "simulated": True,
            "note": "This is a simulated dark web search. Real dark web monitoring requires specialized tools and legal considerations.",
            "results": []
        }
        
        # Save results
        self.results["dark_web_search"] = result
        return result

    def analyze_social_media_profile(self, profile_url: str) -> Dict[str, Any]:
        """
        Analyze a social media profile (basic public information).
        
        Args:
            profile_url: URL of the social media profile
            
        Returns:
            Dict with profile information
        """
        print(f"{Fore.BLUE}[*] Analyzing social media profile: {profile_url}")
        
        result = {
            "profile_url": profile_url,
            "platform": None,
            "username": None,
            "public_info": {},
            "note": "This analysis only uses publicly available information"
        }
        
        # Determine platform
        if "twitter.com" in profile_url or "x.com" in profile_url:
            result["platform"] = "Twitter/X"
            result["username"] = profile_url.split("/")[-1]
        elif "instagram.com" in profile_url:
            result["platform"] = "Instagram"
            result["username"] = profile_url.split("/")[-1]
        elif "facebook.com" in profile_url:
            result["platform"] = "Facebook"
            result["username"] = profile_url.split("/")[-1]
        elif "linkedin.com/in" in profile_url:
            result["platform"] = "LinkedIn"
            result["username"] = profile_url.split("/")[-1]
        elif "github.com" in profile_url:
            result["platform"] = "GitHub"
            result["username"] = profile_url.split("/")[-1]
        else:
            result["platform"] = "Unknown"
            result["username"] = "Unknown"
        
        print(f"{Fore.GREEN}[+] Identified as {result['platform']} profile for user: {result['username']}")
        
        try:
            response = self.session.get(profile_url, timeout=10)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, 'html.parser')
                
                # Extract basic public info (this is platform dependent and would need more sophisticated handling)
                result["public_info"]["title"] = soup.title.text if soup.title else None
                result["public_info"]["scrape_time"] = datetime.datetime.now()
                
                print(f"{Fore.GREEN}[+] Retrieved basic public profile information")
                
                # Advanced analysis would depend on the platform
                if result["platform"] == "GitHub":
                    # For GitHub we can extract repos, contributions, etc.
                    print(f"{Fore.BLUE}[*] Performing GitHub-specific analysis")
                    
                    # Get number of repositories
                    repos_element = soup.select_one("span.Counter")
                    if repos_element:
                        result["public_info"]["repositories"] = repos_element.text.strip()
                        print(f"{Fore.GREEN}[+] Found approximately {repos_element.text.strip()} repositories")
                    
                    # Get contribution info
                    contrib_element = soup.select_one("div.js-yearly-contributions h2")
                    if contrib_element:
                        result["public_info"]["contributions"] = contrib_element.text.strip()
                        print(f"{Fore.GREEN}[+] Contribution info: {contrib_element.text.strip()}")
            else:
                print(f"{Fore.RED}[!] Failed to retrieve profile: Status code {response.status_code}")
                result["error"] = f"HTTP status {response.status_code}"
        except Exception as e:
            print(f"{Fore.RED}[!] Error analyzing profile: {e}")
            result["error"] = str(e)
        
        # Save results
        if "social_media_analysis" not in self.results:
            self.results["social_media_analysis"] = []
        
        self.results["social_media_analysis"].append(result)
        return result

    def create_geolocation_map(self, locations: List[Dict[str, Any]], output_file: str = None) -> str:
        """
        Create a map with the specified locations.
        
        Args:
            locations: List of locations with latitude and longitude
            output_file: Output HTML file name
            
        Returns:
            Path to the map file
        """
        if not output_file:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"osint_map_{timestamp}.html"
        
        output_path = os.path.join(self.output_dir, output_file)
        
        print(f"{Fore.BLUE}[*] Creating geolocation map with {len(locations)} locations")
        
        # Create map centered on first location or default to world view
        if locations and "latitude" in locations[0] and "longitude" in locations[0]:
            m = folium.Map(location=[locations[0]["latitude"], locations[0]["longitude"]], zoom_start=10)
        else:
            m = folium.Map(location=[0, 0], zoom_start=2)
        
        # Add markers for each location
        for loc in locations:
            if "latitude" in loc and "longitude" in loc:
                popup_text = f"<b>{loc.get('name', 'Location')}</b><br>"
                
                # Add other details to popup if available
                for key, value in loc.items():
                    if key not in ["latitude", "longitude", "name"]:
                        popup_text += f"{key}: {value}<br>"
                
                folium.Marker(
                    location=[loc["latitude"], loc["longitude"]],
                    popup=folium.Popup(popup_text, max_width=300),
                    icon=folium.Icon(color="red", icon="info-sign")
                ).add_to(m)
        
        # Save the map
        m.save(output_path)
        print(f"{Fore.GREEN}[+] Map saved to {output_path}")
        
        return output_path

    def network_scan(self, target: str) -> Dict[str, Any]:
        """
        Perform a basic network scan.

        Args:
            target: IP or domain to scan

        Returns:
            Dict with scan results
        """
        print(f"{Fore.BLUE}[*] Performing network scan on {target}")

        result = {
            "target": target,
            "time": datetime.datetime.now(),
            "is_ip": self.is_ip_address(target),
            "open_ports": []
        }

        if not result["is_ip"]:
            try:
                ip = socket.gethostbyname(target)
                result["resolved_ip"] = ip
                print(f"{Fore.GREEN}[+] Resolved {target} to {ip}")
            except socket.gaierror:
                print(f"{Fore.RED}[!] Could not resolve domain {target}")
                return result
        else:
            result["resolved_ip"] = target

        ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]

        print(f"{Fore.BLUE}[*] Scanning common ports...")
        for port in tqdm(ports, desc="Port Scanning"):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                conn_result = s.connect_ex((result["resolved_ip"], port))
                if conn_result == 0:
                    service = socket.getservbyport(port) if port < 1024 else "unknown"
                    port_info = {
                        "port": port,
                        "service": service,
                        "state": "open"
                    }
                    result["open_ports"].append(port_info)
                    print(f"{Fore.GREEN}[+] Port {port} ({service}) is open")
                s.close()
            except:
                pass

        for port_info in result["open_ports"]:
            port = port_info["port"]
            try:
                if port in [80, 443, 8080]:
                    protocol = "https" if port == 443 else "http"
                    try:
                        response = self.session.get(f"{protocol}://{result['resolved_ip']}", timeout=3)
                        server = response.headers.get('Server')
                        if server:
                            port_info["banner"] = f"Server: {server}"
                            print(f"{Fore.GREEN}[+] Port {port} banner: {server}")
                    except:
                        pass
                else:
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(1)
                        s.connect((result["resolved_ip"], port))
                        s.send(b"HELP\r\n")
                        banner = s.recv(1024)
                        s.close()
                        if banner:
                            banner_str = banner.decode('utf-8', errors='ignore').strip()
                            port_info["banner"] = banner_str
                            print(f"{Fore.GREEN}[+] Port {port} banner: {banner_str[:40]}...")
                    except:
                        pass
            except Exception as e:
                print(f"{Fore.RED}[!] Error during banner grabbing for port {port}: {e}")

        self.results["network_scan"] = result
        return result


    def crawl_website(self, url: str, max_pages: int = 20) -> Dict[str, Any]:
        """
        Crawl a website to discover pages, links and content.
        
        Args:
            url: Starting URL
            max_pages: Maximum number of pages to crawl
            
        Returns:
            Dict with crawl results
        """
        if not url.startswith(('http://', 'https://')):
            url = f"http://{url}"
        
        print(f"{Fore.BLUE}[*] Crawling website: {url}")
        print(f"{Fore.YELLOW}[!] Limited to {max_pages} pages")
        
        result = {
            "start_url": url,
            "pages": {},
            "emails": set(),
            "links": set(),
            "forms": [],
            "technologies": set()
        }
        
        # Parse the domain from the URL
        parsed_url = requests.utils.urlparse(url)
        base_domain = parsed_url.netloc
        
        # Queue of URLs to crawl
        to_crawl = [url]
        crawled = set()
        
        while to_crawl and len(crawled) < max_pages:
            current_url = to_crawl.pop(0)
            if current_url in crawled:
                continue
            
            try:
                print(f"{Fore.BLUE}[*] Crawling: {current_url}")
                response = self.session.get(current_url, timeout=10)
                crawled.add(current_url)
                
                if response.status_code == 200:
                    # Parse the page content
                    soup = BeautifulSoup(response.text, 'html.parser')
                    
                    # Extract page title
                    title = soup.title.text.strip() if soup.title else "No Title"
                    
                    # Store page info
                    result["pages"][current_url] = {
                        "title": title,
                        "status_code": response.status_code,
                        "content_length": len(response.text),
                        "headers": dict(response.headers)
                    }
                    
                    # Extract emails
                    email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
                    found_emails = set(re.findall(email_pattern, response.text))
                    valid_emails = {email for email in found_emails if self.is_email(email)}
                    result["emails"].update(valid_emails)
                    
                    if valid_emails:
                        print(f"{Fore.GREEN}[+] Found {len(valid_emails)} email(s) on {current_url}")
                    
                    # Extract links
                    links = soup.find_all('a', href=True)
                    for link in links:
                        href = link['href']
                        
                        # Convert relative URLs to absolute
                        if href.startswith('/'):
                            href = f"{parsed_url.scheme}://{base_domain}{href}"
                        elif not href.startswith(('http://', 'https://')):
                            # Skip anchors and javascript links
                            if href.startswith('#') or href.startswith('javascript:'):
                                continue
                            href = f"{parsed_url.scheme}://{base_domain}/{href}"
                        
                        # Only add links from the same domain
                        if base_domain in href:
                            result["links"].add(href)
                            
                            # Add to crawl queue if not already crawled
                            if href not in crawled and href not in to_crawl:
                                to_crawl.append(href)
                    
                    # Extract forms
                    forms = soup.find_all('form')
                    for form in forms:
                        form_info = {
                            "action": form.get('action', ''),
                            "method": form.get('method', 'get'),
                            "inputs": []
                        }
                        
                        # Get input fields
                        inputs = form.find_all(['input', 'textarea', 'select'])
                        for input_field in inputs:
                            field_info = {
                                "type": input_field.get('type', 'text'),
                                "name": input_field.get('name', ''),
                                "id": input_field.get('id', '')
                            }
                            form_info["inputs"].append(field_info)
                        
                        result["forms"].append(form_info)
                    
                    # Detect technologies
                    # Simple detection based on common patterns
                    if "WordPress" in response.text:
                        result["technologies"].add("WordPress")
                    if "wp-content" in response.text:
                        result["technologies"].add("WordPress")
                    if "Joomla" in response.text:
                        result["technologies"].add("Joomla")
                    if "Drupal" in response.text:
                        result["technologies"].add("Drupal")
                    if "bootstrap.min.css" in response.text or "bootstrap.css" in response.text:
                        result["technologies"].add("Bootstrap")
                    if "jquery.min.js" in response.text or "jquery.js" in response.text:
                        result["technologies"].add("jQuery")
                    if "react.min.js" in response.text or "react.js" in response.text:
                        result["technologies"].add("React")
                    if "angular.min.js" in response.text or "angular.js" in response.text:
                        result["technologies"].add("Angular")
                    
                    # Check for common security headers
                    security_headers = {
                        "Strict-Transport-Security": "HSTS",
                        "Content-Security-Policy": "CSP",
                        "X-XSS-Protection": "XSS Protection",
                        "X-Content-Type-Options": "Content Type Options",
                        "X-Frame-Options": "Frame Options"
                    }
                    
                    found_headers = []
                    for header, name in security_headers.items():
                        if header in response.headers:
                            found_headers.append(name)
                    
                    if found_headers:
                        print(f"{Fore.GREEN}[+] Security headers found: {', '.join(found_headers)}")
                        result["pages"][current_url]["security_headers"] = found_headers
                    
                else:
                    print(f"{Fore.YELLOW}[!] Got status code {response.status_code} for {current_url}")
                    result["pages"][current_url] = {
                        "status_code": response.status_code,
                        "error": f"HTTP {response.status_code}"
                    }
            
            except Exception as e:
                print(f"{Fore.RED}[!] Error crawling {current_url}: {e}")
                result["pages"][current_url] = {
                    "error": str(e)
                }
        
        # Convert sets to lists for JSON serialization
        result["emails"] = list(result["emails"])
        result["links"] = list(result["links"])
        result["technologies"] = list(result["technologies"])
        
        print(f"{Fore.GREEN}[+] Crawled {len(crawled)} pages")
        print(f"{Fore.GREEN}[+] Found {len(result['emails'])} unique emails")
        print(f"{Fore.GREEN}[+] Found {len(result['links'])} unique links")
        print(f"{Fore.GREEN}[+] Found {len(result['technologies'])} technologies")
        
        # Save results
        self.results["website_crawl"] = result
        return result
    
    def search_leaks(self, query: str) -> Dict[str, Any]:
        """
        Search for data leaks containing the query (simulated).
        
        Args:
            query: Search query
            
        Returns:
            Dict with search results
        """
        print(f"{Fore.BLUE}[*] Searching for leaks containing: {query}")
        print(f"{Fore.YELLOW}[!] Note: This is a simulated search. For real searches, use specialized services.")
        
        result = {
            "query": query,
            "timestamp": datetime.datetime.now(),
            "simulated": True,
            "results": []
        }
        
        # Save results
        self.results["leak_search"] = result
        return result
    
    def analyze_phone_number(self, phone: str) -> Dict[str, Any]:
        """
        Analyze a phone number.
        
        Args:
            phone: Phone number to analyze
            
        Returns:
            Dict with phone information
        """
        print(f"{Fore.BLUE}[*] Analyzing phone number: {phone}")
        
        # Clean the phone number
        cleaned_phone = re.sub(r'\D', '', phone)
        
        result = {
            "original": phone,
            "cleaned": cleaned_phone,
            "valid_format": False,
            "country": None,
            "type": None
        }
        
        # Basic validation
        if len(cleaned_phone) >= 10:
            result["valid_format"] = True
            print(f"{Fore.GREEN}[+] Phone number has valid format")
            
            # Try to determine country (very basic)
            if cleaned_phone.startswith('1') and len(cleaned_phone) == 11:
                result["country"] = "United States/Canada"
                print(f"{Fore.GREEN}[+] Country: United States/Canada")
            elif cleaned_phone.startswith('44') and len(cleaned_phone) >= 11:
                result["country"] = "United Kingdom"
                print(f"{Fore.GREEN}[+] Country: United Kingdom")
            elif cleaned_phone.startswith('61') and len(cleaned_phone) >= 11:
                result["country"] = "Australia"
                print(f"{Fore.GREEN}[+] Country: Australia")
            else:
                result["country"] = "Unknown"
                print(f"{Fore.YELLOW}[!] Country: Unknown")
        else:
            print(f"{Fore.RED}[!] Phone number has invalid format")
        
        # Note about real-world usage
        print(f"{Fore.YELLOW}[!] Note: For complete phone number intelligence, consider using specialized APIs")
        
        # Save results
        self.results["phone_analysis"] = result
        return result
    
    def generate_report(self, output_format: str = "markdown") -> str:
        """
        Generate a comprehensive report from collected results.
        
        Args:
            output_format: Format of the report ('markdown', 'html', 'txt')
            
        Returns:
            Path to the report file
        """
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        target_safe = re.sub(r'[^\w\-_]', '_', self.target) if self.target else "osint"
        
        if output_format == "html":
            filename = f"{target_safe}_report_{timestamp}.html"
            report_type = "HTML"
        elif output_format == "txt":
            filename = f"{target_safe}_report_{timestamp}.txt"
            report_type = "Plain Text"
        else:  # Default to markdown
            filename = f"{target_safe}_report_{timestamp}.md"
            report_type = "Markdown"
            output_format = "markdown"
        
        output_path = os.path.join(self.output_dir, filename)
        
        print(f"{Fore.BLUE}[*] Generating {report_type} report...")
        
        # Start building the report
        if output_format == "markdown":
            report = f"# OSINT Report: {self.target}\n\n"
            report += f"Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            
            # Add summary
            report += "## Summary\n\n"
            
            target_type = self.analyze_target()
            report += f"Target type: **{target_type}**\n\n"
            
            # Add sections based on available results
            if "ip_analysis" in self.results:
                ip_data = self.results["ip_analysis"]
                report += "## IP Analysis\n\n"
                report += f"- IP: {ip_data.get('ip', 'N/A')}\n"
                
                # Geolocation
                geo = ip_data.get('geolocation', {})
                if geo:
                    report += "### Geolocation\n\n"
                    for key, value in geo.items():
                        report += f"- {key}: {value}\n"
                
                # Blacklist check
                blacklist = ip_data.get('blacklist_check', {})
                if blacklist:
                    report += "\n### Blacklist Check\n\n"
                    report += f"- Blacklisted: {blacklist.get('blacklisted', 'Unknown')}\n"
                    if blacklist.get('detected_by'):
                        report += f"- Detected by: {', '.join(blacklist.get('detected_by', []))}\n"
                
                # Open ports
                ports = ip_data.get('ports', [])
                if ports:
                    report += "\n### Open Ports\n\n"
                    for port in ports:
                        report += f"- Port {port}\n"
            
            if "domain_analysis" in self.results:
                domain_data = self.results["domain_analysis"]
                report += "\n## Domain Analysis\n\n"
                report += f"- Domain: {domain_data.get('domain', 'N/A')}\n"
                
                # WHOIS
                whois_data = domain_data.get('whois', {})
                if whois_data:
                    report += "\n### WHOIS Information\n\n"
                    for key, value in whois_data.items():
                        if value:
                            report += f"- {key}: {value}\n"
                
                # DNS Records
                dns = domain_data.get('dns_records', {})
                if dns:
                    report += "\n### DNS Records\n\n"
                    for record_type, records in dns.items():
                        if records:
                            report += f"#### {record_type.upper()} Records\n\n"
                            for record in records:
                                report += f"- {record}\n"
                            report += "\n"
                
                # Subdomains
                subdomains = domain_data.get('subdomains', [])
                if subdomains:
                    report += "\n### Subdomains\n\n"
                    for subdomain in subdomains:
                        report += f"- {subdomain.get('name')}: {subdomain.get('ip')}\n"
            
            if "email_analysis" in self.results:
                email_data = self.results["email_analysis"]
                report += "\n## Email Analysis\n\n"
                report += f"- Email: {email_data.get('email', 'N/A')}\n"
                report += f"- Username: {email_data.get('username', 'N/A')}\n"
                report += f"- Domain: {email_data.get('domain', 'N/A')}\n"
                report += f"- Valid Format: {email_data.get('valid_format', 'Unknown')}\n"
                report += f"- Has MX Records: {email_data.get('has_mx_records', 'Unknown')}\n"
                
                # Breach info (simulated)
                breach = email_data.get('breach_info', {})
                if breach:
                    report += "\n### Breach Information\n\n"
                    report += f"- Breach Detected: {breach.get('breach_detected', 'Unknown')}\n"
                    if breach.get('note'):
                        report += f"- Note: {breach.get('note')}\n"
            
            if "username_analysis" in self.results:
                username_data = self.results["username_analysis"]
                report += "\n## Username Analysis\n\n"
                report += f"- Username: {username_data.get('username', 'N/A')}\n"
                
                # Platform checks
                platforms = username_data.get('platforms', {})
                if platforms:
                    report += "\n### Social Media Presence\n\n"
                    for platform, data in platforms.items():
                        if data.get('exists'):
                            report += f"- {platform}: Profile found ({data.get('url', 'N/A')})\n"
            
            if "network_scan" in self.results:
                scan_data = self.results["network_scan"]
                report += "\n## Network Scan\n\n"
                report += f"- Target: {scan_data.get('target', 'N/A')}\n"
                if "resolved_ip" in scan_data:
                    report += f"- Resolved IP: {scan_data.get('resolved_ip')}\n"
                
                # Open ports
                ports = scan_data.get('open_ports', [])
                if ports:
                    report += "\n### Open Ports\n\n"
                    for port_info in ports:
                        port_str = f"- Port {port_info.get('port')} ({port_info.get('service', 'unknown')})"
                        if "banner" in port_info:
                            port_str += f": {port_info['banner']}"
                        report += port_str + "\n"
            
            if "website_crawl" in self.results:
                crawl_data = self.results["website_crawl"]
                report += "\n## Website Crawl Results\n\n"
                report += f"- Start URL: {crawl_data.get('start_url', 'N/A')}\n"
                report += f"- Pages Crawled: {len(crawl_data.get('pages', {}))}\n"
                report += f"- Emails Found: {len(crawl_data.get('emails', []))}\n"
                report += f"- Links Found: {len(crawl_data.get('links', []))}\n"
                
                # Technologies
                techs = crawl_data.get('technologies', [])
                if techs:
                    report += "\n### Technologies Detected\n\n"
                    for tech in techs:
                        report += f"- {tech}\n"
                
                # Emails
                emails = crawl_data.get('emails', [])
                if emails:
                    report += "\n### Discovered Emails\n\n"
                    for email in emails:
                        report += f"- {email}\n"
            
            # Add disclaimer
            report += "\n## Disclaimer\n\n"
            report += "This report was generated for informational purposes only. The use of this information must comply with all applicable laws and regulations. The tool's author and user assume no responsibility for any misuse of the provided information.\n"
            
        elif output_format == "html":
            # Generate HTML report
            report = """<!DOCTYPE html>
<html>
<head>
    <title>OSINT Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; }
        h1 { color: #2c3e50; }
        h2 { color: #3498db; margin-top: 30px; }
        h3 { color: #2980b9; }
        .container { max-width: 1200px; margin: 0 auto; }
        .section { margin-bottom: 30px; border-bottom: 1px solid #eee; padding-bottom: 20px; }
        .footer { margin-top: 50px; font-size: 0.8em; color: #7f8c8d; }
    </style>
</head>
<body>
    <div class="container">
        <h1>OSINT Report: """ + self.target + """</h1>
        <p>Generated on: """ + datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
        
        <div class="section">
            <h2>Summary</h2>
            <p>Target type: <strong>""" + self.analyze_target() + """</strong></p>
        </div>
"""
            
            # Add IP Analysis section if available
            if "ip_analysis" in self.results:
                ip_data = self.results["ip_analysis"]
                report += """
        <div class="section">
            <h2>IP Analysis</h2>
            <p>IP: """ + str(ip_data.get('ip', 'N/A')) + """</p>
"""
                
                # Geolocation
                geo = ip_data.get('geolocation', {})
                if geo:
                    report += """
            <h3>Geolocation</h3>
            <ul>
"""
                    for key, value in geo.items():
                        report += f"                <li>{key}: {value}</li>\n"
                    report += "            </ul>\n"
                
                report += "        </div>\n"
            
            # Add more sections for other result types...
            
            # Add disclaimer
            report += """
        <div class="footer">
            <h2>Disclaimer</h2>
            <p>This report was generated for informational purposes only. The use of this information must comply with all applicable laws and regulations. The tool's author and user assume no responsibility for any misuse of the provided information.</p>
        </div>
    </div>
</body>
</html>
"""
        
        else:  # Plain text
            report = f"OSINT REPORT: {self.target}\n"
            report += f"=" * (len(self.target) + 13) + "\n\n"
            report += f"Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            
            # Add summary
            report += "SUMMARY\n-------\n\n"
            report += f"Target type: {self.analyze_target()}\n\n"
            
            # Add more sections based on available results...
            
            # Add disclaimer
            report += "\nDISCLAIMER\n----------\n\n"
            report += "This report was generated for informational purposes only. The use of this information must comply with all applicable laws and regulations. The tool's author and user assume no responsibility for any misuse of the provided information.\n"
        
        # Write report to file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(report)
        
        print(f"{Fore.GREEN}[+] Report saved to {output_path}")
        return output_path


def main():
    """Main function to run the tool from command line."""
    parser = argparse.ArgumentParser(description="")
    parser.add_argument("--target", "-t", help="Target to investigate (domain, IP, email, username)")
    parser.add_argument("--output", "-o", help="Output directory", default="results")
    parser.add_argument("--report", "-r", help="Generate report format", choices=["markdown", "html", "txt"], default="markdown")
    
    # Mode group
    mode_group = parser.add_argument_group("Mode")
    mode_group.add_argument("--domain", "-d", action="store_true", help="Run domain analysis")
    mode_group.add_argument("--ip", "-i", action="store_true", help="Run IP analysis")
    mode_group.add_argument("--email", "-e", action="store_true", help="Run email analysis")
    mode_group.add_argument("--username", "-u", action="store_true", help="Run username analysis")
    mode_group.add_argument("--phone", "-p", help="Run phone number analysis")
    mode_group.add_argument("--crawl", "-c", action="store_true", help="Crawl website")
    mode_group.add_argument("--metadata", "-m", help="Extract metadata from file")
    mode_group.add_argument("--network", "-n", action="store_true", help="Perform network scan")
    mode_group.add_argument("--social", "-s", help="Analyze social media profile")
    
    args = parser.parse_args()
    
    # Create OSINT instance
    osint = PyOSINT(target=args.target, output_dir=args.output)
    
    # Determine what to do based on arguments
    if args.target:
        target_type = osint.analyze_target()
        print(f"{Fore.BLUE}[*] Detected target type: {target_type}")
        
        # Run analysis based on explicit mode or detected type
        if args.domain or target_type == "domain":
            osint.analyze_domain()
        
        if args.ip or target_type == "ip":
            osint.analyze_ip()
        
        if args.email or target_type == "email":
            osint.analyze_email()
        
        if args.username or target_type == "username":
            osint.check_username()
        
        if args.phone:
            osint.analyze_phone_number(args.phone if args.phone else args.target)
        
        if args.crawl and (target_type == "domain" or args.domain):
            osint.crawl_website(args.target)
        
        if args.network:
            osint.network_scan(args.target)
        
        if args.social:
            osint.analyze_social_media_profile(args.social if args.social else args.target)
    
    if args.metadata:
        osint.extract_metadata(args.metadata)
    
    # Save results to JSON
    osint.save_results()
    
    # Generate report if results exist
    if osint.results:
        osint.generate_report(args.report)
    else:
        print(f"{Fore.YELLOW}[!] No results to generate report from")


if __name__ == "__main__":
    try:
        print_banner()  # calling banner function before main
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Operation cancelled by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Fore.RED}[!] Error: {e}")
        sys.exit(1)
