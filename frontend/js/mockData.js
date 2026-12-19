const ATTACK_TYPES = ["Brute Force Attack","SQL Injection Attempt","Malware Detected","Suspicious Login","Port Scan","DDoS Attack","Phishing URL","Privilege Escalation","Unusual Data Transfer","XSS Attempt"];
const SEVERITIES = ["Critical","High","Medium","Low"];
const STATUSES = ["Open","Investigating","Escalated","Resolved"];

function rndIp(){return `${rnd(1,223)}.${rnd(0,255)}.${rnd(0,255)}.${rnd(1,254)}`;}
function rnd(a,b){return Math.floor(Math.random()*(b-a+1))+a;}
function pick(arr){return arr[Math.floor(Math.random()*arr.length)];}
function timeAgo(min){const d=new Date(Date.now()-min*60000);return d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});}

let alertIdSeq = 4590;
function genAlert(){
  return {
    id: "ALT-" + (alertIdSeq++),
    title: pick(ATTACK_TYPES),
    severity: pick(SEVERITIES),
    sourceIp: rndIp(),
    destIp: rndIp(),
    protocol: pick(["TCP","UDP","HTTP","HTTPS","SSH"]),
    status: pick(STATUSES),
    confidence: rnd(60,99),
    riskScore: rnd(20,98),
    time: timeAgo(rnd(0,180)),
    mitre: pick(["T1110 Brute Force","T1190 Exploit Public-Facing App","T1566 Phishing","T1059 Command & Scripting","T1071 Application Layer Protocol"]),
    rawLog: `${rndIp()} - - [${new Date().toISOString()}] "GET /login HTTP/1.1" 401 512`
  };
}

const MOCK_ALERTS = Array.from({length: 40}, genAlert);

const MITRE_DATA = [
  {id:"T1110",name:"Brute Force",tactic:"Credential Access"},
  {id:"T1110.001",name:"Password Guessing",tactic:"Credential Access"},
  {id:"T1190",name:"Exploit Public-Facing Application",tactic:"Initial Access"},
  {id:"T1566",name:"Phishing",tactic:"Initial Access"},
  {id:"T1059",name:"Command and Scripting Interpreter",tactic:"Execution"},
  {id:"T1059.001",name:"PowerShell",tactic:"Execution"},
  {id:"T1071",name:"Application Layer Protocol",tactic:"Command and Control"},
  {id:"T1486",name:"Data Encrypted for Impact",tactic:"Impact"},
  {id:"T1078",name:"Valid Accounts",tactic:"Persistence"},
  {id:"T1046",name:"Network Service Discovery",tactic:"Discovery"},
  {id:"T1041",name:"Exfiltration Over C2 Channel",tactic:"Exfiltration"},
  {id:"T1548",name:"Abuse Elevation Control Mechanism",tactic:"Privilege Escalation"}
];

const AI_RESPONSES = [
  "This alert indicates a possible brute-force attack against SSH.\n\nObserved:\n• 47 failed login attempts\n• Same source IP\n• 3-minute interval\n• Successful login afterward\n\nRecommended investigation:\n1. Check source reputation\n2. Review authentication logs\n3. Verify affected account",
  "Based on the traffic pattern, this looks like reconnaissance activity — sequential port probes from a single source. Recommend blocking the IP at the firewall and monitoring for follow-up exploitation attempts.",
  "The payload signature matches a known SQL injection pattern targeting the login form. Confidence is high (91%). Suggest isolating the affected web server and reviewing the WAF ruleset.",
  "This event correlates with 3 prior alerts from the same source IP over the last hour, forming a probable attack chain: reconnaissance → credential access → privilege escalation. I'd escalate this to L2.",
  "IP reputation check shows this address has been reported in 14 abuse databases in the past 30 days, associated with botnet C2 traffic. Recommend immediate blocking."
];

const SOURCE_LIST = [
  {name:"Firewall", status:"Connected", logs:12482},
  {name:"IDS/IPS", status:"Connected", logs:8931},
  {name:"Endpoint/EDR", status:"Connected", logs:20114},
  {name:"Servers", status:"Connected", logs:5602},
  {name:"Cloud", status:"Degraded", logs:1287},
  {name:"Web Servers", status:"Connected", logs:9410},
  {name:"Auth Systems", status:"Connected", logs:3345}
];

const RBAC = [
  {feat:"Dashboard", Admin:"✓",Manager:"✓",L2:"✓",L1:"✓",Viewer:"✓"},
  {feat:"Investigate", Admin:"✓",Manager:"✓",L2:"✓",L1:"✓",Viewer:"View"},
  {feat:"Edit Rules", Admin:"✓",Manager:"✓",L2:"✓",L1:"✗",Viewer:"✗"},
  {feat:"User Mgmt", Admin:"✓",Manager:"✓",L2:"✗",L1:"✗",Viewer:"✗"},
  {feat:"Response Actions", Admin:"✓",Manager:"✓",L2:"✓",L1:"Limited",Viewer:"✗"}
];

const SOAR_PLAYBOOKS = [
  {name:"Block Malicious IP", status:"Ready", last:"12 min ago"},
  {name:"Isolate Endpoint", status:"Ready", last:"1 hr ago"},
  {name:"Send Alert Email", status:"Ready", last:"5 min ago"},
  {name:"Create Ticket", status:"Ready", last:"22 min ago"},
  {name:"Notify SOC Manager", status:"Ready", last:"—"}
];
