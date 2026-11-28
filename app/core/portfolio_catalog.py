"""Public 3-case index based on the user supplied Agentic SOC architecture.

These seven-stage investigations are DESIGN WORKFLOWS. Current demo runs
L1/L2 and only conditionally L3; it does not execute SOAR or HITL response.
"""
SCENARIOS = [
  {'id':'CASE-IDENTITY-001','sample':'portfolio-identity-001','title':'Suspected account takeover & lateral access',
   'source_scenario':'4-1', 'evidence_domains':['VPN','MFA','Windows 4624/4625','Firewall','Sysmon'],
   'baseline_tool':'identity_access_review','attack_hypotheses':['T1078','T1021'],
   'verification_limit':'Common user/IP and a time sequence do not establish stolen credentials or session continuity.'},
  {'id':'CASE-EXFIL-002','sample':'portfolio-exfil-002','title':'Suspected external data exfiltration',
   'source_scenario':'4-2','evidence_domains':['Proxy','NetFlow','EDR','DLP','CASB','Approval'],
   'baseline_tool':'exfil_transfer_review','attack_hypotheses':['T1567'],
   'verification_limit':'Upload counters and data labels do not prove which files were disclosed or received.'},
  {'id':'CASE-AUTH-003','sample':'portfolio-auth-003','title':'Password spraying success assessment',
   'source_scenario':'4-3','evidence_domains':['Windows 4624/4625','MFA','VPN','IAM'],
   'baseline_tool':'password_spray_review','attack_hypotheses':['T1110.003','T1078'],
   'verification_limit':'Failed logins on a shared source IP and a success report do not prove account takeover.'},
]
