import random
from fastapi import APIRouter, Depends

from ..auth import get_current_user
from ..models import User

router = APIRouter(prefix="/threat-intel", tags=["threat-intel"])

# To go live: sign up for free API keys at virustotal.com and abuseipdb.com,
# store them as environment variables, and replace the body of this function
# with real httpx/requests calls to:
#   https://www.virustotal.com/api/v3/ip_addresses/{ip}
#   https://api.abuseipdb.com/api/v2/check?ipAddress={ip}


@router.get("")
def lookup(query: str, current_user: User = Depends(get_current_user)):
    malicious = random.random() > 0.4
    return {
        "query": query,
        "malicious": malicious,
        "score": random.randint(65, 98) if malicious else random.randint(0, 15),
        "country": random.choice(["Russia", "China", "USA", "Netherlands", "Brazil", "Vietnam", "Ukraine"]),
        "isp": random.choice(["DigitalOcean LLC", "OVH SAS", "Hetzner Online", "Choopa LLC", "Amazon AWS"]),
        "category": random.choice(["Botnet C2", "Scanner", "Malware Host", "Spam Source"]) if malicious else "Clean",
        "detections": random.randint(8, 40) if malicious else 0,
        "lastSeen": f"{random.randint(1,72)}h ago" if malicious else "—",
        "sources": ["VirusTotal", "AbuseIPDB"],
    }
