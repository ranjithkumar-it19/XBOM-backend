from typing import Dict, Any, Tuple

def calculate_sbom_vulnerability_risk(
    cvss_base: float,
    known_exploited: str,
    reachability: str,
    criticality: str,
    exposure: str,
    weights: Dict[str, float] = None,
    thresholds: Dict[str, float] = None
) -> Tuple[float, str]:
    """
    Calculates SBOM vulnerability risk score and priority tier according to
    the exact formula from the source workbook:
    =IF(OR(A2="",NOT(ISNUMBER(E2)),E2<0,E2>10,F2="",G2="",H2="",I2=""),"",
      ROUND(E2*Scoring!$B$2/10
      + IF(F2="Yes",Scoring!$B$3,IF(F2="Unknown",Scoring!$B$3/2,0))
      + IF(G2="Yes",Scoring!$B$4,IF(G2="Unknown",Scoring!$B$4/2,0))
      + IF(H2="High",Scoring!$B$5,IF(H2="Low",0,Scoring!$B$5/2))
      + IF(I2="Public",Scoring!$B$6,IF(I2="Isolated",0,Scoring!$B$6/2)),0))
    """
    if weights is None:
        weights = {
            "cvss": 40.0,
            "known_exploited": 25.0,
            "reachability": 15.0,
            "criticality": 10.0,
            "exposure": 10.0
        }
    if thresholds is None:
        thresholds = {
            "high": 70.0,
            "medium": 40.0
        }

    # 1. CVSS component (scaled from 0-10)
    cvss_score = max(0.0, min(10.0, float(cvss_base or 0.0)))
    cvss_pts = (cvss_score * weights["cvss"]) / 10.0

    # 2. Known exploited component
    ke = (known_exploited or "").strip().lower()
    if ke == "yes":
        kev_pts = weights["known_exploited"]
    elif ke == "unknown":
        kev_pts = weights["known_exploited"] / 2.0
    else:
        kev_pts = 0.0

    # 3. Reachability component
    reach = (reachability or "").strip().lower()
    if reach == "yes":
        reach_pts = weights["reachability"]
    elif reach == "unknown":
        reach_pts = weights["reachability"] / 2.0
    else:
        reach_pts = 0.0

    # 4. Criticality component
    crit = (criticality or "").strip().lower()
    if crit == "high":
        crit_pts = weights["criticality"]
    elif crit == "low":
        crit_pts = 0.0
    else: # Medium or Unknown
        crit_pts = weights["criticality"] / 2.0

    # 5. Exposure component
    expo = (exposure or "").strip().lower()
    if expo == "public":
        expo_pts = weights["exposure"]
    elif expo == "isolated":
        expo_pts = 0.0
    else: # Internal or Unknown
        expo_pts = weights["exposure"] / 2.0

    total_score = round(cvss_pts + kev_pts + reach_pts + crit_pts + expo_pts)
    total_score = max(0.0, min(100.0, total_score))

    # Priority determination
    if total_score >= thresholds["high"]:
        priority = "High"
    elif total_score >= thresholds["medium"]:
        priority = "Medium"
    else:
        priority = "Low"

    return total_score, priority
