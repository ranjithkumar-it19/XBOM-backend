from typing import Dict, Any, Tuple

def get_sensitivity_points(sensitivity: str) -> int:
    s = (sensitivity or "").strip().lower()
    if s == "critical":
        return 3
    elif s == "high":
        return 2
    elif s == "moderate":
        return 1
    return 0

def get_lifetime_points(lifetime_years: float) -> int:
    years = float(lifetime_years or 0.0)
    if years >= 10.0:
        return 3
    elif years >= 7.0:
        return 2
    elif years >= 3.0:
        return 1
    return 0

def get_exposure_points(exposure: str) -> int:
    e = (exposure or "").strip().lower()
    if "public" in e:
        return 3
    elif "partner" in e or "third" in e:
        return 2
    elif "internal" in e:
        return 1
    return 0 # Air-gapped

def get_criticality_points(criticality: str) -> int:
    c = (criticality or "").strip().lower()
    if c == "high":
        return 3
    elif c == "low":
        return 1
    return 2 # Medium or Unknown

def get_upgrade_points(upgrade_path: str) -> int:
    u = (upgrade_path or "").strip().lower()
    if "hardware" in u or "not upgradeable" in u:
        return 3
    elif "firmware" in u or "vendor" in u:
        return 2
    elif "software" in u:
        return 1
    return 0 # Configuration change

def calculate_hndl_exposure(
    quantum_vulnerable: str,
    use_case: str,
    lifetime_years: float,
    threshold_years: float = 5.0
) -> str:
    """
    =IF(AND(QuantumVulnerable=="Yes", OR(UseCase=="Key establishment", UseCase=="Encryption", UseCase=="Key wrapping"), Lifetime >= 5.0), "Yes", "No")
    """
    qv = (quantum_vulnerable or "").strip().lower() == "yes"
    uc = (use_case or "").strip().lower()
    is_encrypt_or_exchange = any(k in uc for k in ["key establishment", "encryption", "key wrapping"])
    long_life = float(lifetime_years or 0.0) >= threshold_years
    
    if qv and is_encrypt_or_exchange and long_life:
        return "Yes"
    return "No"

def calculate_cbom_priority(
    quantum_vulnerable: str,
    sensitivity: str,
    lifetime_years: float,
    exposure: str,
    criticality: str,
    upgrade_path: str,
    weights: Dict[str, float] = None,
    thresholds: Dict[str, float] = None
) -> Tuple[int, int, int, int, int, int, str]:
    """
    Calculates CBOM points and priority score (0-100) exactly matching workbook formula:
    =IF(I3="","",IFERROR(VLOOKUP(AF3,Scoring!$T$4:$U$7,2,FALSE),1)
      *ROUND((AJ3*Scoring!$B$4+AK3*Scoring!$B$5+AL3*Scoring!$B$6+AM3*Scoring!$B$7+AN3*Scoring!$B$8)
      /(Scoring!$B$15*Scoring!$B$9)*100,0))
    """
    if weights is None:
        weights = {
            "sensitivity": 25.0,
            "lifetime": 25.0,
            "exposure": 20.0,
            "criticality": 20.0,
            "upgrade": 10.0
        }
    if thresholds is None:
        thresholds = {
            "high": 65.0,
            "medium": 40.0
        }

    p_sens = get_sensitivity_points(sensitivity)
    p_life = get_lifetime_points(lifetime_years)
    p_expo = get_exposure_points(exposure)
    p_crit = get_criticality_points(criticality)
    p_upg = get_upgrade_points(upgrade_path)

    # Multiplier: 1.0 for Yes, Classically weak, Unknown; 0.0 for No
    qv = (quantum_vulnerable or "").strip().lower()
    if qv == "no":
        multiplier = 0.0
    else:
        multiplier = 1.0

    raw_score = (
        p_sens * weights["sensitivity"] +
        p_life * weights["lifetime"] +
        p_expo * weights["exposure"] +
        p_crit * weights["criticality"] +
        p_upg * weights["upgrade"]
    )
    # Normalized by (max_points=3.0 * total_weights=100)
    score = int(multiplier * round((raw_score / 300.0) * 100))
    score = max(0, min(100, score))

    if score >= thresholds["high"]:
        suggested_priority = "High"
    elif score >= thresholds["medium"]:
        suggested_priority = "Medium"
    else:
        suggested_priority = "Low"

    return p_sens, p_life, p_expo, p_crit, p_upg, score, suggested_priority
