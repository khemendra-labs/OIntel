# OIntel : Advanced Open Source Intelligence Tool
![Alt text](OIntel.png)
## Overview

OIntel is an advanced Open Source Intelligence (OSINT) tool designed for security researchers, penetration testers, and cybersecurity professionals. It provides a comprehensive framework for gathering intelligence from publicly available sources.

## Features

- **Domain Analysis**: WHOIS data, DNS records, subdomains, email extraction
- **IP Intelligence**: Geolocation, blacklist checks, reverse DNS, port scanning
- **Email Investigation**: Format validation, domain analysis, breach simulation
- **Username Reconnaissance**: Social media profile discovery
- **Web Crawling**: Link discovery, email harvesting, technology detection
- **Network Scanning**: Port scanning with service detection and banner grabbing
- **Metadata Extraction**: Analyze files for hidden information
- **Phone Number Analysis**: Basic validation and country detection
- **Social Media Analysis**: Profile information gathering
- **Reporting**: Comprehensive report generation in multiple formats

## Installation

### Requirements

```
pip install requests beautifulsoup4 dnspython python-whois pillow folium tqdm colorama shodan pyexifinfo censys tweepy censys pydnsbl
```

### Getting Started

1. Clone or download the tool
2. Install dependencies
3. Run with appropriate parameters

## Basic Usage

```
python OIntel.py --target example.com
```

This will automatically detect the target type and run appropriate analyses.

## Command Line Arguments

### Main Options

- `--target, -t`: Target to investigate (domain, IP, email, username)
- `--output, -o`: Output directory (default: "results")
- `--report, -r`: Report format (markdown, html, txt)

### Analysis Modes

- `--domain, -d`: Force domain analysis
- `--ip, -i`: Force IP analysis
- `--email, -e`: Force email analysis
- `--username, -u`: Force username analysis
- `--phone, -p`: Analyze phone number
- `--crawl, -c`: Crawl website
- `--metadata, -m`: Extract metadata from file
- `--network, -n`: Perform network scan
- `--social, -s`: Analyze social media profile

## Examples

### Domain Analysis
```
python OIntel.py --target example.com --domain
```

### Email Investigation
```
python OIntel.py --target john.doe@example.com --email
```

### Username Reconnaissance
```
python OIntel.py --target johndoe --username
```

### IP Intelligence
```
python OIntel.py --target 8.8.8.8 --ip
```

### Website Crawling
```
python OIntel.py --target example.com --crawl
```

### Network Scanning
```
python OIntel.py --target example.com --network
```

### Metadata Extraction
```
python OIntel.py --metadata document.pdf
```

### Phone Analysis
```
python OIntel.py --phone "+1 (555) 123-4567"
```

### Social Media Analysis
```
python OIntel.py --social "https://twitter.com/username"
```

### Generate HTML Report
```
python OIntel.py --target example.com --report html
```

## Combining Multiple Analyses

You can combine multiple analysis types in a single command:

```
python OIntel.py --target example.com --domain --crawl --network --report html
```

## Disclaimer
**IMPORTANT**: This tool is still in development. Some features like social media analysis, email investigation, and phone number analysis are still in progress and may not function as expected. Use at your own risk and only on systems you have permission to analyze.
