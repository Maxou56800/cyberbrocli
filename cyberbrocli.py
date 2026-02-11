#!/usr/bin/env python3
"""
CyberBro CLI - IOC Search Tool
A command-line interface for searching IOCs using the CyberBro API
"""

import argparse
import configparser
import csv
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Any

import requests


# ANSI Color codes
class Colors:
    """ANSI color codes for terminal output"""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # Foreground colors
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"

    @staticmethod
    def disable():
        """Disable all colors"""
        Colors.RESET = ""
        Colors.BOLD = ""
        Colors.DIM = ""
        Colors.RED = ""
        Colors.GREEN = ""
        Colors.YELLOW = ""
        Colors.BLUE = ""
        Colors.MAGENTA = ""
        Colors.CYAN = ""
        Colors.WHITE = ""
        Colors.GRAY = ""


# Global verbosity flag
VERBOSE = False


def log_verbose(message: str):
    """Print message only if verbose mode is enabled"""
    if VERBOSE:
        print(f"{Colors.GRAY}[DEBUG] {message}{Colors.RESET}", file=sys.stderr)


def log_info(message: str):
    """Print info message"""
    print(f"{Colors.CYAN}{message}{Colors.RESET}")


def log_warning(message: str):
    """Print warning message"""
    print(f"{Colors.YELLOW}WARNING: {message}{Colors.RESET}")


def log_error(message: str):
    """Print error message"""
    print(f"{Colors.RED}ERROR: {message}{Colors.RESET}", file=sys.stderr)


def log_success(message: str):
    """Print success message"""
    print(f"{Colors.GREEN}{message}{Colors.RESET}")


class CyberBroClient:
    """Client for interacting with the CyberBro API"""

    # All available modules
    ALL_MODULES = [
        "abuseipdb",
        "abusix",
        "alienvault",
        "bad_asn",
        "chrome_extension",
        "criminalip",
        "crowdstrike",
        "crtsh",
        "dfir_iris",
        "github",
        "google",
        "google_dns",
        "google_safe_browsing",
        "hudsonrock",
        "ioc_one",
        "ioc_one_html",
        "ioc_one_pdf",
        "ipapi",
        "ipinfo",
        "ipquery",
        "mde",
        "misp",
        "opencti",
        "phishtank",
        "rdap_whois",
        "reverse_dns",
        "rl_analyze",
        "rosti",
        "shodan",
        "spur",
        "threatfox",
        "urlscan",
        "virustotal",
        "webscout",
    ]

    def __init__(
        self,
        base_url: str,
        timeout: int = 300,
        verify_ssl: bool = True,
        proxy: Optional[str] = None,
        auth_user: Optional[str] = None,
        auth_pass: Optional[str] = None,
        user_agent: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ):
        """
        Initialize CyberBro client

        Args:
            base_url: Base URL of the CyberBro API (e.g., http://localhost:5000/api/)
            timeout: Maximum time to wait for analysis completion (seconds)
            verify_ssl: Whether to verify SSL certificates (default: True)
            proxy: Proxy URL (supports http://, https://, socks5://, socks5h://)
            auth_user: Username for HTTP Basic Authentication
            auth_pass: Password for HTTP Basic Authentication
            user_agent: Custom User-Agent header
            headers: Custom HTTP headers dict (e.g., {"Authorization": "Bearer token"})
        """
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()

        # Configure proxy if provided
        if proxy:
            # Support both HTTP/HTTPS and SOCKS proxies
            self.session.proxies = {"http": proxy, "https": proxy}
            log_verbose(f"Using proxy: {proxy}")

        # Configure Basic Authentication if provided
        if auth_user and auth_pass:
            from requests.auth import HTTPBasicAuth

            self.session.auth = HTTPBasicAuth(auth_user, auth_pass)
            log_verbose(f"Using Basic Auth with user: {auth_user}")

        # Set custom User-Agent if provided
        if user_agent:
            self.session.headers.update({"User-Agent": user_agent})
            log_verbose(f"Using custom User-Agent: {user_agent}")
        else:
            # Set default User-Agent
            self.session.headers.update({"User-Agent": "CyberBro-CLI/1.0"})

        # Set custom headers if provided
        if headers:
            self.session.headers.update(headers)
            log_verbose(f"Using custom headers: {', '.join(headers.keys())}")

        # Disable SSL warnings if verification is disabled
        if not verify_ssl:
            import urllib3

            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def list_modules(self) -> Optional[List[str]]:
        """
        List available modules from the server

        Returns:
            List of available module names, None if failed
        """
        url = f"{self.base_url}/modules"
        log_verbose(f"GET {url}")

        try:
            response = self.session.get(url, timeout=10, verify=self.verify_ssl)
            response.raise_for_status()
            data = response.json()
            modules = data.get("modules", [])
            log_verbose(f"Available modules: {', '.join(modules)}")
            return modules
        except requests.exceptions.RequestException as e:
            log_warning(f"Could not fetch modules from server: {e}")
            log_verbose("Falling back to local module list")
            return None

    def analyze(
        self, ioc: str, engines: List[str], ignore_cache: bool = False
    ) -> Optional[str]:
        """
        Submit an IOC for analysis

        Args:
            ioc: The indicator of compromise to analyze
            engines: List of engine names to use
            ignore_cache: Whether to bypass cache

        Returns:
            Analysis ID if successful, None otherwise
        """
        url = f"{self.base_url}/analyze"
        payload = {"text": ioc, "engines": engines}

        if ignore_cache:
            payload["ignore_cache"] = True

        log_verbose(f"POST {url}")
        log_verbose(f"Payload: {json.dumps(payload, indent=2)}")

        try:
            response = self.session.post(
                url, json=payload, timeout=30, verify=self.verify_ssl
            )
            response.raise_for_status()
            data = response.json()
            log_verbose(f"Response: {json.dumps(data, indent=2)}")
            return data.get("analysis_id")
        except requests.exceptions.RequestException as e:
            log_error(f"Error submitting analysis: {e}")
            return None

    def is_analysis_complete(self, analysis_id: str) -> bool:
        """
        Check if analysis is complete

        Args:
            analysis_id: The analysis ID to check

        Returns:
            True if complete, False otherwise
        """
        url = f"{self.base_url}/is_analysis_complete/{analysis_id}"

        log_verbose(f"GET {url}")

        try:
            response = self.session.get(url, timeout=10, verify=self.verify_ssl)
            response.raise_for_status()
            data = response.json()
            log_verbose(f"Analysis complete: {data.get('complete', False)}")
            return data.get("complete", False)
        except requests.exceptions.RequestException as e:
            log_error(f"Error checking analysis status: {e}")
            return False

    def get_results(self, analysis_id: str) -> Optional[Dict]:
        """
        Get analysis results

        Args:
            analysis_id: The analysis ID

        Returns:
            Analysis results as dictionary, None if error
        """
        url = f"{self.base_url}/results/{analysis_id}"

        log_verbose(f"GET {url}")

        try:
            response = self.session.get(url, timeout=30, verify=self.verify_ssl)
            response.raise_for_status()
            data = response.json()
            log_verbose(
                f"Retrieved {len(data) if isinstance(data, list) else 1} result(s)"
            )
            return data
        except requests.exceptions.RequestException as e:
            log_error(f"Error retrieving results: {e}")
            return None

    def search_ioc(
        self, iocs: List[str], engines: List[str], ignore_cache: bool = False
    ) -> Optional[Dict]:
        """
        Search one or more IOCs and wait for results

        Args:
            iocs: List of indicators of compromise to search
            engines: List of engine names to use
            ignore_cache: Whether to bypass cache

        Returns:
            Analysis results or None if error/timeout
        """
        # Join all IOCs with newlines for submission
        ioc_text = "\n".join(iocs)

        log_verbose(
            f"Submitting {len(iocs)} IOC(s) for analysis with {len(engines)} engine(s)..."
        )

        analysis_id = self.analyze(ioc_text, engines, ignore_cache)
        if not analysis_id:
            return None

        log_verbose(f"Analysis ID: {analysis_id}")
        if VERBOSE:
            print(
                f"{Colors.CYAN}Waiting for analysis to complete{Colors.RESET}",
                end="",
                flush=True,
            )

        start_time = time.time()
        while time.time() - start_time < self.timeout:
            if self.is_analysis_complete(analysis_id):
                if VERBOSE:
                    print()
                    log_verbose("Analysis complete! Retrieving results...")
                return self.get_results(analysis_id)

            if VERBOSE:
                print(".", end="", flush=True)
            time.sleep(2)

        print()
        log_error("Analysis timeout reached")
        return None


def read_iocs_from_file(filepath: Path) -> List[str]:
    """Read IOCs from a text file (one per line)"""
    try:
        # Get absolute path for better error messages
        abs_path = filepath.absolute()

        with open(filepath, "r", encoding="utf-8") as f:
            # Read lines, strip whitespace, and filter out empty lines and comments
            iocs = [
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            ]
        log_verbose(f"Read {len(iocs)} IOC(s) from {abs_path}")
        return iocs
    except FileNotFoundError:
        log_error(f"File not found: {filepath.absolute()}")
        log_error(f"Current working directory: {Path.cwd()}")
        sys.exit(1)
    except Exception as e:
        log_error(f"Failed to read IOCs from file {filepath}: {e}")
        sys.exit(1)


def load_config(config_path: Path) -> configparser.ConfigParser:
    """Load configuration from config.ini"""
    config = configparser.ConfigParser()

    if config_path.exists():
        config.read(config_path)
    else:
        # Create default config
        config["cyberbro"] = {"url": "http://localhost:5000/api/", "timeout": "300"}

        config["modules"] = {}
        for module in CyberBroClient.ALL_MODULES:
            config["modules"][module] = "true"

    return config


def get_enabled_modules(
    config: configparser.ConfigParser, exclude: List[str]
) -> List[str]:
    """Get list of enabled modules from config, minus excluded ones"""
    enabled = []

    if "modules" in config:
        for module in CyberBroClient.ALL_MODULES:
            if module in exclude:
                continue

            # Default to enabled if not in config
            if config["modules"].getboolean(module, fallback=True):
                enabled.append(module)
    else:
        # If no modules section, enable all except excluded
        enabled = [m for m in CyberBroClient.ALL_MODULES if m not in exclude]

    return enabled


def format_results(results: Dict) -> str:
    """Format results as pretty JSON"""
    return json.dumps(results, indent=2, ensure_ascii=False)


def format_results_colored(results: Any, indent: int = 0) -> str:
    """Format results with colors for terminal display"""
    output = []
    indent_str = "  " * indent

    if isinstance(results, dict):
        output.append(f"{indent_str}{{")
        items = list(results.items())
        for i, (key, value) in enumerate(items):
            is_last = i == len(items) - 1
            comma = "" if is_last else ","

            if isinstance(value, (dict, list)):
                output.append(f'{indent_str}  {Colors.BLUE}"{key}"{Colors.RESET}: ')
                output.append(format_results_colored(value, indent + 1).lstrip())
                output[-1] += comma
            elif isinstance(value, str):
                output.append(
                    f'{indent_str}  {Colors.BLUE}"{key}"{Colors.RESET}: {Colors.GREEN}"{value}"{Colors.RESET}{comma}'
                )
            elif isinstance(value, bool):
                val_str = "true" if value else "false"
                output.append(
                    f'{indent_str}  {Colors.BLUE}"{key}"{Colors.RESET}: {Colors.MAGENTA}{val_str}{Colors.RESET}{comma}'
                )
            elif isinstance(value, (int, float)):
                output.append(
                    f'{indent_str}  {Colors.BLUE}"{key}"{Colors.RESET}: {Colors.YELLOW}{value}{Colors.RESET}{comma}'
                )
            elif value is None:
                output.append(
                    f'{indent_str}  {Colors.BLUE}"{key}"{Colors.RESET}: {Colors.DIM}null{Colors.RESET}{comma}'
                )
        output.append(f"{indent_str}}}")

    elif isinstance(results, list):
        output.append(f"{indent_str}[")
        for i, item in enumerate(results):
            is_last = i == len(results) - 1
            comma = "" if is_last else ","

            if isinstance(item, (dict, list)):
                formatted = format_results_colored(item, indent + 1)
                output.append(formatted + comma)
            elif isinstance(item, str):
                output.append(
                    f'{indent_str}  {Colors.GREEN}"{item}"{Colors.RESET}{comma}'
                )
            elif isinstance(item, bool):
                val_str = "true" if item else "false"
                output.append(
                    f"{indent_str}  {Colors.MAGENTA}{val_str}{Colors.RESET}{comma}"
                )
            elif isinstance(item, (int, float)):
                output.append(
                    f"{indent_str}  {Colors.YELLOW}{item}{Colors.RESET}{comma}"
                )
            elif item is None:
                output.append(f"{indent_str}  {Colors.DIM}null{Colors.RESET}{comma}")
        output.append(f"{indent_str}]")

    return "\n".join(output)


def flatten_dict(d: Dict, parent_key: str = "", sep: str = ".") -> Dict:
    """Flatten nested dictionary for CSV export"""
    items = []
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            items.extend(flatten_dict(v, new_key, sep=sep).items())
        elif isinstance(v, list):
            # Convert lists to JSON strings for CSV
            items.append((new_key, json.dumps(v, ensure_ascii=False)))
        else:
            items.append((new_key, v))
    return dict(items)


def format_value_for_table(value: Any, max_width: int = 80) -> str:
    """Format a value for display in ASCII table"""
    if value is None:
        return f"{Colors.DIM}null{Colors.RESET}"
    elif isinstance(value, bool):
        val_str = "true" if value else "false"
        return f"{Colors.MAGENTA}{val_str}{Colors.RESET}"
    elif isinstance(value, (int, float)):
        return f"{Colors.YELLOW}{value}{Colors.RESET}"
    elif isinstance(value, str):
        # Don't truncate URLs
        if value.startswith(("http://", "https://")):
            return f"{Colors.GREEN}{value}{Colors.RESET}"
        # Truncate other long strings
        if len(value) > max_width:
            return f"{Colors.GREEN}{value[:max_width-3]}...{Colors.RESET}"
        return f"{Colors.GREEN}{value}{Colors.RESET}"
    elif isinstance(value, list):
        if not value:
            return "[]"
        # Format list items
        if all(isinstance(x, str) for x in value):
            joined = ", ".join(value)
            if len(joined) > max_width:
                return f"{Colors.CYAN}[{joined[:max_width-6]}...]{Colors.RESET}"
            return f"{Colors.CYAN}[{joined}]{Colors.RESET}"
        else:
            return f"{Colors.CYAN}{json.dumps(value, ensure_ascii=False)}{Colors.RESET}"
    elif isinstance(value, dict):
        return f"{Colors.CYAN}{{...}}{Colors.RESET}"
    else:
        return str(value)


def format_results_as_tables(results: Any) -> str:
    """Format results as ASCII tables - one table per module per IOC"""
    output = []

    if not isinstance(results, list):
        results = [results]

    for ioc_idx, ioc_result in enumerate(results, 1):
        if not isinstance(ioc_result, dict):
            continue

        # Extract IOC identifier
        ioc_name = ioc_result.get("observable", f"IOC #{ioc_idx}")
        ioc_type = ioc_result.get("type", "Unknown")

        # Header for this IOC
        output.append(f"\n{Colors.BOLD}{'='*100}{Colors.RESET}")
        output.append(
            f"{Colors.BOLD}{Colors.CYAN}IOC: {ioc_name} ({ioc_type}){Colors.RESET}"
        )
        output.append(f"{Colors.BOLD}{'='*100}{Colors.RESET}\n")

        # Track if this IOC has any results
        has_any_results = False

        # Process each module
        for module_name, module_data in sorted(ioc_result.items()):
            # Skip metadata fields
            if module_name in ("observable", "type", "reversed_success"):
                continue

            # Skip null/empty modules
            if module_data is None:
                continue

            # Skip modules with no meaningful data
            if isinstance(module_data, dict):
                # Skip if count is 0
                if module_data.get("count") == 0:
                    continue
                # Skip if scan_count is 0
                if module_data.get("scan_count") == 0:
                    continue
                # Skip if device_count is 0
                if module_data.get("device_count") == 0:
                    continue
                # Skip if total is 0 (for Google results)
                if module_data.get("total") == 0:
                    continue
                # Skip if results is empty list
                if "results" in module_data and module_data["results"] == []:
                    continue
            elif isinstance(module_data, list):
                # Skip empty lists
                if not module_data:
                    continue

            # If we get here, this module has data
            has_any_results = True

            # Module header
            output.append(
                f"\n{Colors.BOLD}{Colors.BLUE}[{module_name.upper()}]{Colors.RESET}"
            )
            output.append(f"{Colors.DIM}{'-'*100}{Colors.RESET}")

            if isinstance(module_data, dict):
                # Display as key-value table
                for key, value in module_data.items():
                    if isinstance(value, dict):
                        # Nested dict - show summary
                        output.append(
                            f"  {Colors.BOLD}{key:30}{Colors.RESET} : {format_value_for_table(value, 65)}"
                        )
                    elif isinstance(value, list):
                        if not value:
                            output.append(f"  {Colors.BOLD}{key:30}{Colors.RESET} : []")
                        elif len(value) <= 5 and all(
                            isinstance(x, (str, int, float)) for x in value
                        ):
                            # Show small lists inline
                            output.append(
                                f"  {Colors.BOLD}{key:30}{Colors.RESET} : {format_value_for_table(value)}"
                            )
                        else:
                            # Show list items one per line
                            output.append(f"  {Colors.BOLD}{key:30}{Colors.RESET} :")
                            for item in value[:10]:  # Limit to first 10 items
                                if isinstance(item, dict):
                                    # Show dict summary
                                    summary = ", ".join(
                                        f"{k}={v}" for k, v in list(item.items())[:3]
                                    )
                                    output.append(
                                        f"    - {format_value_for_table(summary, 90)}"
                                    )
                                else:
                                    output.append(
                                        f"    - {format_value_for_table(item, 90)}"
                                    )
                            if len(value) > 10:
                                output.append(
                                    f"    {Colors.DIM}... and {len(value) - 10} more{Colors.RESET}"
                                )
                    else:
                        output.append(
                            f"  {Colors.BOLD}{key:30}{Colors.RESET} : {format_value_for_table(value)}"
                        )
            elif isinstance(module_data, list):
                for item in module_data:
                    output.append(f"  - {format_value_for_table(item, 95)}")
            else:
                output.append(f"  {format_value_for_table(module_data)}")

        # If no results from any module for this IOC, show message
        if not has_any_results:
            output.append(f"{Colors.YELLOW}No results{Colors.RESET}")

        output.append("")  # Blank line between IOCs

    return "\n".join(output)


def save_to_json(results: Any, filepath: Path):
    """Save results to JSON file"""
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        log_verbose(f"Results saved to: {filepath}")
    except Exception as e:
        log_error(f"Failed to save JSON: {e}")


def save_to_csv(results: Any, filepath: Path):
    """Save results to CSV file"""
    try:
        if not isinstance(results, list):
            results = [results]

        # Flatten all results
        flattened = [flatten_dict(r) for r in results]

        if not flattened:
            log_error("No data to save to CSV")
            return

        # Get all unique keys
        all_keys = set()
        for item in flattened:
            all_keys.update(item.keys())

        # Sort keys for consistent output
        fieldnames = sorted(all_keys)

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(flattened)

        log_success(f"Results saved to: {filepath}")
    except Exception as e:
        log_error(f"Failed to save CSV: {e}")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Search IOCs using the CyberBro API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Available modules:
  {', '.join(CyberBroClient.ALL_MODULES)}

Examples:
  %(prog)s 8.8.8.8
  %(prog)s malicious.com 13.37.13.37 $MD5 $SHA1$ $SHA256
  %(prog)s --file iocs.txt
  %(prog)s 296c1f9234d3605216825597770584efcfec9de2dbb439aba3f3fd433c7b9077 --exclude virustotal
  %(prog)s example.com --url http://cyberbro.example.com/api/
  %(prog)s phishing.com --no-cache
        """,
    )

    parser.add_argument(
        "iocs",
        nargs="*",
        metavar="IOC",
        help="Indicator(s) of Compromise to search (can specify multiple)",
    )
    parser.add_argument(
        "--file",
        "-f",
        type=Path,
        metavar="FILE",
        help="File containing IOCs (one per line)",
    )
    parser.add_argument(
        "--exclude",
        nargs="+",
        default=[],
        metavar="MODULE",
        help="Module(s) to exclude from the search",
    )
    parser.add_argument(
        "--include",
        metavar="MODULES",
        help="Comma-separated list of modules to include (overrides config.ini)",
    )
    parser.add_argument(
        "--list-modules",
        action="store_true",
        help="List available modules from server and exit",
    )
    parser.add_argument(
        "--url", metavar="URL", help="Override CyberBro API URL from config.ini"
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).parent / "config.ini",
        metavar="PATH",
        help="Path to config file (default: config.ini)",
    )
    parser.add_argument(
        "--no-cache", action="store_true", help="Ignore cache and force fresh analysis"
    )
    parser.add_argument(
        "--timeout",
        type=int,
        metavar="SECONDS",
        help="Maximum time to wait for analysis (default: from config or 300)",
    )
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="Proxy URL (http://, https://, socks5://, socks5h://)",
    )
    parser.add_argument(
        "--auth-user", metavar="USERNAME", help="HTTP Basic Authentication username"
    )
    parser.add_argument(
        "--auth-pass", metavar="PASSWORD", help="HTTP Basic Authentication password"
    )
    parser.add_argument(
        "--user-agent", metavar="STRING", help="Custom User-Agent header"
    )
    parser.add_argument(
        "--header",
        "-H",
        action="append",
        metavar="HEADER",
        help="Custom HTTP header in 'Name: Value' format (can be used multiple times)",
    )
    parser.add_argument(
        "-C",
        dest="working_dir",
        type=Path,
        metavar="DIR",
        help=argparse.SUPPRESS,  # Hidden option used by wrapper script
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        metavar="FILE",
        help="Save results to file (JSON or CSV based on extension)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format (default: ASCII tables)",
    )
    parser.add_argument(
        "--no-colors", action="store_true", help="Disable colored output"
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="Enable verbose/debug output"
    )

    args = parser.parse_args()

    # Change to working directory if specified (used by wrapper script)
    if hasattr(args, "working_dir") and args.working_dir:
        try:
            os.chdir(args.working_dir)
            log_verbose(f"Changed working directory to: {args.working_dir}")
        except Exception as e:
            log_error(f"Failed to change directory to {args.working_dir}: {e}")

    # Load configuration first
    config = load_config(args.config)

    # Set global verbosity
    global VERBOSE
    VERBOSE = args.verbose or config.getboolean("cyberbro", "verbose", fallback=False)

    # Handle --list-modules
    if args.list_modules:
        # Disable colors for list output unless explicitly enabled
        use_colors = not args.no_colors and config.getboolean(
            "cyberbro", "colors", fallback=True
        )
        if not use_colors:
            Colors.disable()

        api_url = args.url or config.get(
            "cyberbro", "url", fallback="http://localhost:5000/api/"
        )
        verify_ssl = not config.getboolean("cyberbro", "insecure_tls", fallback=False)

        # Get proxy, auth, headers for connection
        proxy = config.get("cyberbro", "proxy", fallback=None)
        if proxy and not proxy.strip():
            proxy = None
        auth_user = config.get("cyberbro", "auth_user", fallback=None)
        auth_pass = config.get("cyberbro", "auth_pass", fallback=None)
        user_agent = config.get("cyberbro", "user_agent", fallback=None)

        custom_headers = {}
        if config.has_option("cyberbro", "headers"):
            headers_str = config.get("cyberbro", "headers")
            if headers_str and headers_str.strip():
                try:
                    custom_headers = json.loads(headers_str)
                except json.JSONDecodeError:
                    pass

        client = CyberBroClient(
            api_url,
            300,
            verify_ssl,
            proxy,
            auth_user,
            auth_pass,
            user_agent,
            custom_headers,
        )

        server_modules = client.list_modules()

        if server_modules:
            log_info(f"Available modules from server ({len(server_modules)}):")
            for module in sorted(server_modules):
                enabled = config.getboolean("modules", module, fallback=True)
                status = (
                    f"{Colors.GREEN}enabled{Colors.RESET}"
                    if enabled
                    else f"{Colors.GRAY}disabled{Colors.RESET}"
                )
                print(f"  {module:<25} [{status}]")
        else:
            log_info(
                f"Available modules (local list - {len(CyberBroClient.ALL_MODULES)}):"
            )
            for module in sorted(CyberBroClient.ALL_MODULES):
                enabled = config.getboolean("modules", module, fallback=True)
                status = (
                    f"{Colors.GREEN}enabled{Colors.RESET}"
                    if enabled
                    else f"{Colors.GRAY}disabled{Colors.RESET}"
                )
                print(f"  {module:<25} [{status}]")

        sys.exit(0)

    # Collect IOCs from command line and/or file
    iocs = list(args.iocs) if args.iocs else []
    if args.file:
        iocs.extend(read_iocs_from_file(args.file))

    if not iocs:
        log_error("No IOCs provided. Specify IOCs as arguments or use --file option.")
        parser.print_help()
        sys.exit(1)

    log_verbose(f"Total IOCs to process: {len(iocs)}")

    # Handle colors
    use_colors = not args.no_colors and config.getboolean(
        "cyberbro", "colors", fallback=True
    )
    if not use_colors:
        Colors.disable()

    log_verbose(f"Verbose mode enabled")
    log_verbose(f"Colors: {use_colors}")

    # Get API URL
    api_url = args.url or config.get(
        "cyberbro", "url", fallback="http://localhost:5000/api/"
    )

    # Get timeout
    timeout = args.timeout or config.getint("cyberbro", "timeout", fallback=300)

    # Get SSL verification setting
    verify_ssl = not config.getboolean("cyberbro", "insecure_tls", fallback=False)

    # Get proxy settings
    proxy = (
        args.proxy
        if hasattr(args, "proxy") and args.proxy
        else config.get("cyberbro", "proxy", fallback=None)
    )
    if proxy and not proxy.strip():
        proxy = None

    # Get authentication settings
    auth_user = (
        args.auth_user
        if hasattr(args, "auth_user") and args.auth_user
        else config.get("cyberbro", "auth_user", fallback=None)
    )
    auth_pass = (
        args.auth_pass
        if hasattr(args, "auth_pass") and args.auth_pass
        else config.get("cyberbro", "auth_pass", fallback=None)
    )
    if auth_user and not auth_user.strip():
        auth_user = None
    if auth_pass and not auth_pass.strip():
        auth_pass = None

    # Get user-agent setting
    user_agent = (
        args.user_agent
        if hasattr(args, "user_agent") and args.user_agent
        else config.get("cyberbro", "user_agent", fallback=None)
    )
    if user_agent and not user_agent.strip():
        user_agent = None

    # Parse custom headers from command line and config
    custom_headers = {}

    # First, try to get headers from config.ini
    if config.has_option("cyberbro", "headers"):
        headers_str = config.get("cyberbro", "headers")
        if headers_str and headers_str.strip():
            try:
                # Parse JSON format from config
                custom_headers = json.loads(headers_str)
                log_verbose(
                    f"Loaded headers from config: {list(custom_headers.keys())}"
                )
            except json.JSONDecodeError as e:
                log_warning(f"Failed to parse headers from config.ini: {e}")

    # Then, add/override with command line headers
    if hasattr(args, "header") and args.header:
        for header in args.header:
            if ":" in header:
                key, value = header.split(":", 1)
                custom_headers[key.strip()] = value.strip()
            else:
                log_warning(
                    f"Ignoring invalid header format: {header} (expected 'Name: Value')"
                )

    # Get enabled modules
    if args.include:
        # --include overrides config.ini
        included_modules = [m.strip() for m in args.include.split(",") if m.strip()]
        # Validate that included modules are valid
        invalid_modules = [
            m for m in included_modules if m not in CyberBroClient.ALL_MODULES
        ]
        if invalid_modules:
            log_warning(
                f"Unknown modules will be ignored: {', '.join(invalid_modules)}"
            )
        enabled_modules = [
            m for m in included_modules if m in CyberBroClient.ALL_MODULES
        ]
        log_verbose(f"Using --include: {', '.join(enabled_modules)}")
    else:
        enabled_modules = get_enabled_modules(config, args.exclude)

    if not enabled_modules:
        log_error("No modules enabled. Check your config.ini or --exclude options.")
        sys.exit(1)

    log_verbose(f"Using CyberBro API: {api_url}")
    if not verify_ssl:
        log_verbose("WARNING: SSL certificate verification is DISABLED")
    log_verbose(f"Enabled modules: {', '.join(enabled_modules)}")

    # Create client and search
    client = CyberBroClient(
        api_url,
        timeout,
        verify_ssl,
        proxy,
        auth_user,
        auth_pass,
        user_agent,
        custom_headers,
    )

    # Submit all IOCs in a single analysis request
    log_verbose(f"Submitting {len(iocs)} IOC(s) in a single analysis request")

    results = client.search_ioc(iocs, enabled_modules, args.no_cache)

    if not results:
        log_error("Failed to retrieve results")
        sys.exit(1)

    # Ensure results is a list
    all_results = results if isinstance(results, list) else [results]

    # Save to file if requested
    if args.output:
        ext = args.output.suffix.lower()
        if ext == ".json":
            save_to_json(all_results, args.output)
        elif ext == ".csv":
            save_to_csv(all_results, args.output)
        else:
            log_error(f"Unsupported file extension: {ext}. Use .json or .csv")
            sys.exit(1)

    # Display results
    if args.json:
        # JSON output
        if use_colors:
            print(format_results_colored(all_results))
        else:
            print(format_results(all_results))
    else:
        # ASCII table output (default)
        print(format_results_as_tables(all_results))

    sys.exit(0)


if __name__ == "__main__":
    main()
