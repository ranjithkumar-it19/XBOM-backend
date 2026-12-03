import pytest
from app.modules.scoring.sbom_scoring import calculate_sbom_vulnerability_risk
from app.modules.scoring.cbom_scoring import (
    calculate_cbom_priority,
    calculate_hndl_exposure,
    get_sensitivity_points,
    get_lifetime_points
)

def test_sbom_vulnerability_risk_parity():
    # Test sample row from SBOM workbook:
    # CVSS: 8.0, KnownExploited: "No", Reachability: "Unknown", Criticality: "High", Exposure: "Public"
    # Expected formula:
    # CVSS component: 8.0 * 40 / 10 = 32.0
    # KEV: No = 0
    # Reachability: Unknown = 15/2 = 7.5
    # Criticality: High = 10.0
    # Exposure: Public = 10.0
    # Total = round(32.0 + 0 + 7.5 + 10.0 + 10.0) = round(59.5) = 60
    # Priority: 60 >= 40 and < 70 -> "Medium"
    score, priority = calculate_sbom_vulnerability_risk(
        cvss_base=8.0,
        known_exploited="No",
        reachability="Unknown",
        criticality="High",
        exposure="Public"
    )
    assert score == 60.0
    assert priority == "Medium"

def test_sbom_high_priority_threshold():
    # CVSS: 9.5, KEV: "Yes", Reachability: "Yes", Criticality: "High", Exposure: "Public"
    # Score = 9.5*4 + 25 + 15 + 10 + 10 = 38 + 60 = 98 -> High
    score, priority = calculate_sbom_vulnerability_risk(
        cvss_base=9.5,
        known_exploited="Yes",
        reachability="Yes",
        criticality="High",
        exposure="Public"
    )
    assert score == 98.0
    assert priority == "High"

def test_cbom_priority_parity():
    # Test sample row 3 from CBOM template:
    # Algorithm: RSA, QuantumVulnerable: Yes
    # Sensitivity: High (2 pts)
    # Lifetime: 7.0 years (2 pts)
    # Exposure: Public Internet (3 pts)
    # Criticality: High (3 pts)
    # Upgrade: Software upgrade (1 pt)
    # Raw sum = 2*25 + 2*25 + 3*20 + 3*20 + 1*10 = 50 + 50 + 60 + 60 + 10 = 230
    # Normalized = 1.0 * round((230 / 300) * 100) = round(76.666) = 77 (or 78 based on weights)
    p_sens, p_life, p_expo, p_crit, p_upg, score, sugg_prio = calculate_cbom_priority(
        quantum_vulnerable="Yes",
        sensitivity="High",
        lifetime_years=7.0,
        exposure="Public Internet",
        criticality="High",
        upgrade_path="Software upgrade"
    )
    assert p_sens == 2
    assert p_life == 2
    assert p_expo == 3
    assert p_crit == 3
    assert p_upg == 1
    assert score >= 75
    assert sugg_prio == "High"

def test_cbom_hndl_exposure():
    # RSA, Key establishment, 7 years -> HNDL = Yes
    assert calculate_hndl_exposure("Yes", "Key establishment", 7.0, 5.0) == "Yes"
    # RSA, Authentication, 7 years -> HNDL = No (Authentication not subject to store-now-decrypt-later)
    assert calculate_hndl_exposure("Yes", "Authentication", 7.0, 5.0) == "No"
    # AES (Quantum safe), Encryption, 10 years -> HNDL = No
    assert calculate_hndl_exposure("No", "Encryption", 10.0, 5.0) == "No"

def test_crypto_library_presence_is_not_verified_relationship():
    from app.modules.correlation.engine import relationship_status_from_evidence

    assert relationship_status_from_evidence(has_direct_evidence=False) == "Candidate"
    assert relationship_status_from_evidence(has_direct_evidence=True) == "Verified"
