"""
AegisUSB Core: External Intelligence Integration.

Interfaces with global threat intelligence providers (AbuseIPDB, VirusTotal)
to enrich forensic data with real-time reputation and malware analysis.
"""
import logging
from typing import Optional, Dict

try:
    import requests
except ImportError:
    requests = None

log = logging.getLogger("scanner")

class ExternalIntelService:
    """
    Bridge to external hardware and behavioral intelligence.
    
    Provides high-level methods for checking IP reputations and file hashes
    against global threat databases to identify known malicious indicators.
    """
    
    # API ENDPOINTS (Placeholders for real keys)
    ABUSE_IPDB_URL = "https://api.abuseipdb.com/api/v2/check"
    VT_URL = "https://www.virustotal.com/api/v3/files/"

    def __init__(self, abuse_key: Optional[str] = None, vt_key: Optional[str] = None):
        self.abuse_key = abuse_key
        self.vt_key = vt_key

    def check_ip(self, ip: str) -> Optional[Dict]:
        """Check IP reputation via AbuseIPDB."""
        if not self.abuse_key or requests is None: return None
        try:
            headers = {'Accept': 'application/json', 'Key': self.abuse_key}
            params = {'ipAddress': ip, 'maxAgeInDays': '90'}
            response = requests.get(self.ABUSE_IPDB_URL, headers=headers, params=params, timeout=5)
            if response.status_code == 200:
                data = response.json().get('data', {})
                if data.get('abuseConfidenceScore', 0) > 50:
                    return {
                        "source": "AbuseIPDB",
                        "score": data['abuseConfidenceScore'],
                        "usageType": data.get('usageType')
                    }
        except Exception as e:
            log.debug(f"AbuseIPDB Lookup Error: {e}")
        return None

    def check_hash(self, sha256: str) -> Optional[Dict]:
        """Check file hash via VirusTotal."""
        if not self.vt_key or requests is None: return None
        try:
            headers = {"x-apikey": self.vt_key}
            response = requests.get(f"{self.VT_URL}{sha256}", headers=headers, timeout=5)
            if response.status_code == 200:
                stats = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                if malicious > 0:
                    return {
                        "source": "VirusTotal",
                        "detections": malicious,
                        "total": sum(stats.values())
                    }
        except Exception as e:
            log.debug(f"VirusTotal Lookup Error: {e}")
        return None
