import random
from datetime import datetime

from sqlmodel import Session, select

from .models import User, Alert
from .auth import hash_password

ATTACK_TYPES = [
    "Brute Force Attack", "SQL Injection Attempt", "Malware Detected",
    "Suspicious Login", "Port Scan", "DDoS Attack", "Phishing URL",
    "Privilege Escalation", "Unusual Data Transfer", "XSS Attempt",
]
SEVERITIES = ["Critical", "High", "Medium", "Low"]
STATUSES = ["Open", "Investigating", "Escalated", "Resolved"]
MITRE = [
    "T1110 Brute Force", "T1190 Exploit Public-Facing App", "T1566 Phishing",
    "T1059 Command & Scripting", "T1071 Application Layer Protocol",
]


def _rnd_ip() -> str:
    return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def seed_if_empty(session: Session):
    if not session.exec(select(User)).first():
        session.add(User(
            username="admin",
            hashed_password=hash_password("admin123"),
            full_name="Anuradha Gorli",
            role="L1 Analyst",
        ))

    if not session.exec(select(Alert)).first():
        for i in range(40):
            severity = random.choice(SEVERITIES)
            failed_ratio = round(random.uniform(0, 1), 2)
            session.add(Alert(
                alert_ref=f"ALT-{4590+i}",
                title=random.choice(ATTACK_TYPES),
                severity=severity,
                source_ip=_rnd_ip(),
                dest_ip=_rnd_ip(),
                protocol=random.choice(["TCP", "UDP", "HTTP", "HTTPS", "SSH"]),
                status=random.choice(STATUSES),
                confidence=random.randint(60, 99),
                risk_score=random.randint(20, 98),
                mitre=random.choice(MITRE),
                raw_log=f'{_rnd_ip()} - - [{datetime.utcnow().isoformat()}] "GET /login HTTP/1.1" 401 512',
                timestamp=datetime.utcnow().isoformat(),
                login_attempts=random.randint(0, 80),
                request_frequency=random.randint(1, 500),
                payload_size=random.randint(50, 2000),
                session_duration=random.randint(1, 600),
                failed_ratio=failed_ratio,
            ))

    session.commit()
